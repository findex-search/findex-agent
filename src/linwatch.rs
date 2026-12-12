//! The Linux Watch: follows an Index Root live after its Scan, so changes reach the Server
//! within a tick instead of at the next periodic Reconcile. Each method is tried in order, and
//! the first that works is used (the log says which, and why the others were skipped):
//!
//! 1. **fanotify** with `FAN_MARK_FILESYSTEM | FAN_REPORT_DFID_NAME` (`CAP_SYS_ADMIN`, kernel
//!    5.9+): the whole filesystem in one mark. Then the same with a mount mark.
//! 2. **inotify**, one watch per Folder up to three quarters of the watch limit; Folders beyond
//!    that are only seen by the periodic Reconcile (every [`PARTIAL_RECONCILE`]).
//! 3. **Periodic Reconcile** only (every [`PARTIAL_RECONCILE`]).
//!
//! A queue overflow ends the Watch with a full Reconcile, which starts a new one. A Watch never
//! crosses into another filesystem and ignores the excluded subtrees. File Identity stays
//! `(st_dev, inode)`; deleted Entries are found through the Local IDs remembered by Name
//! ([`crate::idcache`]). On btrfs a fanotify Watch also keeps a snapshot of those, so after a
//! restart only the Folders changed since the Cursor's generation are re-listed
//! ([`crate::linrecover`]).

use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::time::{Duration, Instant};

use findex_proto::v1::{Change, EntryKind, EntryRecord, change};

use crate::idcache::{Ids, settle};
use crate::linbackend::{Inotify, Pending, Shared, lock, start_fanotify};
use crate::scan::{Mode, Scanned, Stat, Visit, record, walk};

/// A complete Watch (fanotify, or inotify with every Folder watched) still reconciles this
/// often, to catch anything a Change Source missed.
pub(crate) const FULL_RECONCILE: Duration = Duration::from_hours(24);
/// A partial Watch (Folders over the inotify budget) or no Watch at all reconciles this often.
pub(crate) const PARTIAL_RECONCILE: Duration = Duration::from_hours(6);

/// Cursor tag of a Linux Watch: magic, Watch generation, round, btrfs generation.
const CURSOR_MAGIC: &[u8; 8] = b"fdxlinw1";

/// Where a Linux Watch stands. `seq` counts the rounds that produced Changes, so a Cursor the
/// Server didn't acknowledge is noticed; `btrfs_gen` is the filesystem generation the Changes
/// cover (0 when not on btrfs or not known).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Cursor {
    pub(crate) watch: u64,
    pub(crate) seq: u64,
    pub(crate) btrfs_gen: u64,
}

impl Cursor {
    pub(crate) fn encode(self) -> Vec<u8> {
        let mut c = CURSOR_MAGIC.to_vec();
        for w in [self.watch, self.seq, self.btrfs_gen] {
            c.extend_from_slice(&w.to_le_bytes());
        }
        c
    }

    pub(crate) fn decode(c: &[u8]) -> Option<Self> {
        let rest = c.strip_prefix(CURSOR_MAGIC)?;
        if rest.len() != 24 {
            return None;
        }
        let w = |i: usize| -> Option<u64> {
            Some(u64::from_le_bytes(
                rest.get(i * 8..i * 8 + 8)?.try_into().ok()?,
            ))
        };
        Some(Self {
            watch: w(0)?,
            seq: w(1)?,
            btrfs_gen: w(2)?,
        })
    }
}

/// How a Watch follows its Index Root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Method {
    FanotifyFilesystem,
    FanotifyMount,
    Inotify,
    Periodic,
}

impl Method {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::FanotifyFilesystem => "fanotify (filesystem mark)",
            Self::FanotifyMount => "fanotify (mount mark)",
            Self::Inotify => "inotify",
            Self::Periodic => "periodic Reconcile only",
        }
    }

    pub(crate) fn fanotify(self) -> bool {
        matches!(self, Self::FanotifyFilesystem | Self::FanotifyMount)
    }
}

pub(crate) type Attempt<'a, B> = (Method, Box<dyn FnOnce() -> Result<B, String> + 'a>);

/// Tries each method in order and returns the first that started, with the reasons the earlier
/// ones failed. `Periodic` always works.
pub(crate) fn select<B>(
    attempts: Vec<Attempt<'_, B>>,
) -> (Method, Option<B>, Vec<(Method, String)>) {
    let mut failed = Vec::new();
    for (method, start) in attempts {
        match start() {
            Ok(b) => return (method, Some(b), failed),
            Err(why) => failed.push((method, why)),
        }
    }
    (Method::Periodic, None, failed)
}

static STATE_DIR: OnceLock<PathBuf> = OnceLock::new();
static EXCLUDES: OnceLock<Vec<PathBuf>> = OnceLock::new();

/// Turns the Watch on for this process (`sync --watch`); `state_dir` keeps btrfs snapshots.
pub(crate) fn enable(state_dir: &Path, excludes: &[PathBuf]) {
    let _ = STATE_DIR.set(state_dir.to_path_buf());
    let _ = EXCLUDES.set(excludes.to_vec());
}

pub(crate) fn enabled() -> bool {
    STATE_DIR.get().is_some()
}

pub(crate) fn state_dir() -> Option<&'static Path> {
    STATE_DIR.get().map(PathBuf::as_path)
}

pub(crate) fn excludes() -> &'static [PathBuf] {
    EXCLUDES.get().map_or(&[], Vec::as_slice)
}

/// A running Watch of one Index Root.
pub(crate) struct Watch {
    pub(crate) generation: u64,
    pub(crate) seq: u64,
    pub(crate) started: Instant,
    pub(crate) method: Method,
    pub(crate) root: PathBuf,
    canon: PathBuf,
    pub(crate) dev: u64,
    pub(crate) excludes: Vec<PathBuf>,
    pub(crate) inotify: Option<Inotify>,
    pending: Shared,
    stop: Arc<AtomicBool>,
    pub(crate) ids: Ids,
    pub(crate) btrfs: Option<crate::linrecover::Btrfs>,
}

impl Drop for Watch {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

static WATCHES: LazyLock<Mutex<std::collections::HashMap<PathBuf, Watch>>> =
    LazyLock::new(|| Mutex::new(std::collections::HashMap::new()));

impl Watch {
    /// Starts the best method available for `root`.
    pub(crate) fn start(root: &Path, excludes: &[PathBuf]) -> anyhow::Result<Self> {
        use std::os::unix::fs::MetadataExt as _;
        let dev = std::fs::metadata(root)?.dev();
        let canon = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        let pending: Shared = Arc::new(Mutex::new(Pending::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let fan = |filesystem: bool| -> Box<dyn FnOnce() -> Result<Option<Inotify>, String> + '_> {
            let (p, s, c) = (pending.clone(), stop.clone(), canon.clone());
            Box::new(move || {
                start_fanotify(&c, filesystem, p, s)
                    .map(|()| None)
                    .map_err(|e| e.to_string())
            })
        };
        let (p, s) = (pending.clone(), stop.clone());
        let ino: Box<dyn FnOnce() -> Result<Option<Inotify>, String>> =
            Box::new(move || Inotify::start(p, s).map(Some).map_err(|e| e.to_string()));
        let (method, backend, failed) = select(vec![
            (Method::FanotifyFilesystem, fan(true)),
            (Method::FanotifyMount, fan(false)),
            (Method::Inotify, ino),
        ]);
        for (m, why) in failed {
            tracing::info!(root = %root.display(), method = m.name(), reason = why, "Watch method unavailable; trying the next");
        }
        let mut r = [0u8; 8];
        let _ = getrandom::fill(&mut r);
        let mut w = Self {
            generation: u64::from_le_bytes(r),
            seq: 0,
            started: Instant::now(),
            method,
            root: root.to_path_buf(),
            canon,
            dev,
            excludes: excludes.to_vec(),
            inotify: backend.flatten(),
            pending,
            stop,
            ids: Ids::default(),
            btrfs: None,
        };
        if method.fanotify() {
            w.btrfs = crate::linrecover::Btrfs::probe(root);
        }
        Ok(w)
    }

    /// How long this Watch runs before its safety Reconcile.
    fn reconcile_every(&self) -> Duration {
        match (&self.inotify, self.method) {
            (_, Method::Periodic) => PARTIAL_RECONCILE,
            (Some(i), _) if i.unwatched > 0 => PARTIAL_RECONCILE,
            _ => FULL_RECONCILE,
        }
    }

    pub(crate) fn excluded(&self, path: &Path) -> bool {
        self.excludes.iter().any(|x| path.starts_with(x))
    }

    /// An event path (canonical for fanotify) as a path below the Index Root as given; `None`
    /// outside it or inside an excluded subtree.
    fn local_path(&self, p: &Path) -> Option<PathBuf> {
        let rel = p
            .strip_prefix(&self.canon)
            .or_else(|_| p.strip_prefix(&self.root))
            .ok()?;
        let path = if rel.as_os_str().is_empty() {
            self.root.clone()
        } else {
            self.root.join(rel)
        };
        (!self.excluded(&path)).then_some(path)
    }

    pub(crate) fn cursor(&self) -> Cursor {
        Cursor {
            watch: self.generation,
            seq: self.seq,
            btrfs_gen: self.btrfs.as_ref().map_or(0, |b| b.generation),
        }
    }

    /// Walks the subtree at `from` (parent Local ID `parent`), remembering Local IDs and watching
    /// Folders; returns the records.
    pub(crate) fn walk_subtree(&mut self, from: &Path, parent: u64) -> Vec<Change> {
        let mut out = Vec::new();
        let (ids, ino, root) = (&mut self.ids, &mut self.inotify, &self.root);
        let mut visit = |v: Visit<'_>| remember(ids, ino.as_mut(), root, &v);
        let mut emit = |r: EntryRecord| {
            out.push(upsert(r));
            Ok(())
        };
        let _ = walk(
            root,
            from,
            parent,
            self.dev,
            Mode::Active,
            &self.excludes,
            &mut visit,
            &mut emit,
        );
        out
    }

    /// The Local ID of the Folder at `dir` on this filesystem, cached per round.
    pub(crate) fn folder_id(
        &self,
        dir: &Path,
        cache: &mut std::collections::HashMap<PathBuf, Option<u64>>,
    ) -> Option<u64> {
        *cache.entry(dir.to_path_buf()).or_insert_with(|| {
            let m = std::fs::symlink_metadata(dir).ok()?;
            let st = Stat::from(&m);
            (st.dev == self.dev).then_some(st.ino)
        })
    }

    /// Changes for one reported path.
    fn change_at(
        &mut self,
        path: &Path,
        appeared: bool,
        dirs: &mut std::collections::HashMap<PathBuf, Option<u64>>,
        out: &mut Vec<Change>,
    ) {
        let is_root = path == self.root;
        let parent = if is_root {
            Some(0)
        } else {
            path.parent().and_then(|p| self.folder_id(p, dirs))
        };
        let Some(parent) = parent else {
            return; // the parent is gone too: its own delete covers this Entry
        };
        let name = name_of(path).to_vec();
        match std::fs::symlink_metadata(path) {
            Ok(meta) => {
                let st = Stat::from(&meta);
                if st.dev != self.dev {
                    return; // another filesystem is mounted here
                }
                if !is_root && let Some(old) = self.ids.insert(parent, &name, st.ino) {
                    out.push(delete(old));
                }
                out.push(upsert(record(&name, &st, parent)));
                if st.kind == EntryKind::Folder && appeared && !is_root {
                    // Created or moved in: everything below it is new as well.
                    out.extend(self.walk_subtree(path, parent));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !is_root => {
                if let Some(id) = self.ids.remove(parent, &name) {
                    out.push(delete(id));
                }
            }
            Err(_) => {} // unreadable now; the next Reconcile sees it
        }
    }
}

/// Remembers a walked Entry's Local ID by Name and watches walked Folders (inotify).
pub(crate) fn remember(ids: &mut Ids, ino: Option<&mut Inotify>, root: &Path, v: &Visit<'_>) {
    if v.path != root {
        ids.insert(v.parent, v.name, v.st.ino);
    }
    if v.st.kind == EntryKind::Folder
        && let Some(i) = ino
    {
        i.watch(v.path);
    }
}

/// The Name of `path` as an Entry: the Index Root keeps its own name.
pub(crate) fn name_of(path: &Path) -> &[u8] {
    path.file_name().unwrap_or(path.as_os_str()).as_bytes()
}

pub(crate) fn upsert(r: EntryRecord) -> Change {
    Change {
        kind: Some(change::Kind::Upsert(r)),
    }
}

pub(crate) fn delete(id: u64) -> Change {
    Change {
        kind: Some(change::Kind::DeleteLocalId(id)),
    }
}

/// Full Scan by walk, with the Watch started **before** the walk so nothing changing meanwhile
/// is lost.
///
/// # Errors
/// The Index Root can't be read, or `emit` fails.
pub(crate) fn scan(
    root: &Path,
    mode: Mode,
    excludes: &[PathBuf],
    emit: &mut dyn FnMut(EntryRecord) -> anyhow::Result<()>,
) -> anyhow::Result<Scanned> {
    let mut w = Watch::start(root, excludes)?;
    tracing::info!(root = %root.display(), method = w.method.name(), "Watch started");
    let dev = w.dev;
    let (count, skipped) = {
        let (ids, ino) = (&mut w.ids, &mut w.inotify);
        let mut visit = |v: Visit<'_>| remember(ids, ino.as_mut(), root, &v);
        walk(root, root, 0, dev, mode, excludes, &mut visit, emit)?
    };
    if let Some(i) = &w.inotify
        && i.unwatched > 0
    {
        tracing::warn!(root = %root.display(), unwatched = i.unwatched, every_hours = PARTIAL_RECONCILE.as_secs() / 3600, "inotify watch limit reached; the unwatched folders are only seen by the periodic Reconcile");
    }
    let cursor = w.cursor().encode();
    lock(&WATCHES).insert(root.to_path_buf(), w);
    Ok(Scanned {
        count,
        cursor,
        skipped,
    })
}

/// Hands a Watch (back) to the registry.
pub(crate) fn keep(w: Watch) {
    lock(&WATCHES).insert(w.root.clone(), w);
}

/// Changes since `cursor`, or `None` when they can't be told (no Watch for it and no btrfs
/// recovery, an overflow, a Cursor the Server didn't acknowledge, or the safety Reconcile is
/// due).
///
/// # Errors
/// None so far; the signature matches the other Change Sources.
#[allow(clippy::unnecessary_wraps)]
pub(crate) fn read_changes(
    root: &Path,
    cursor: &[u8],
) -> anyhow::Result<Option<(Vec<Change>, Vec<u8>)>> {
    let Some(c) = Cursor::decode(cursor) else {
        return Ok(None);
    };
    let w = lock(&WATCHES).remove(root);
    let mut w = match w {
        Some(w) if w.generation == c.watch => w,
        _ => return Ok(crate::linrecover::recover(root, c)),
    };
    if c.seq != w.seq {
        tracing::warn!(root = %root.display(), "the server missed a batch; running a full Reconcile");
        return Ok(None);
    }
    if w.started.elapsed() >= w.reconcile_every() {
        tracing::info!(root = %root.display(), method = w.method.name(), "periodic safety Reconcile");
        return Ok(None);
    }
    crate::linrecover::maybe_snapshot(&mut w);
    let generation = w
        .btrfs
        .as_ref()
        .and_then(|_| crate::linrecover::Btrfs::read_generation(root));
    let Some(paths) = lock(&w.pending).take() else {
        tracing::warn!(root = %root.display(), "Watch event queue overflowed; running a full Reconcile");
        return Ok(None);
    };
    let mut out = Vec::new();
    let mut dirs = std::collections::HashMap::new();
    for (raw, appeared) in paths {
        if let Some(path) = w.local_path(&raw) {
            w.change_at(&path, appeared, &mut dirs, &mut out);
        }
    }
    let changes = settle(out);
    if !changes.is_empty() {
        w.seq += 1;
        if let Some(b) = &mut w.btrfs {
            b.dirty = true;
        }
    }
    if let (Some(b), Some(g)) = (&mut w.btrfs, generation) {
        b.generation = g;
    }
    let next = w.cursor().encode();
    keep(w);
    Ok(Some((changes, next)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_round_trips_and_rejects_others() {
        let c = Cursor {
            watch: 7,
            seq: 3,
            btrfs_gen: 99,
        };
        assert_eq!(Cursor::decode(&c.encode()), Some(c));
        assert_eq!(Cursor::decode(&crate::winwalk::encode_cursor(7)), None);
        assert_eq!(Cursor::decode(b"fdxlinw1"), None);
        assert_eq!(Cursor::decode(&[]), None);
    }

    #[test]
    fn selection_falls_back_in_order_and_reports_why() {
        let (m, b, failed) = select::<u8>(vec![
            (Method::FanotifyFilesystem, Box::new(|| Err("EPERM".into()))),
            (Method::FanotifyMount, Box::new(|| Err("EINVAL".into()))),
            (Method::Inotify, Box::new(|| Ok(1))),
        ]);
        assert_eq!((m, b), (Method::Inotify, Some(1)));
        assert_eq!(failed.len(), 2);
        assert_eq!(failed[0], (Method::FanotifyFilesystem, "EPERM".to_owned()));
        let (m, b, failed) =
            select::<u8>(vec![(Method::Inotify, Box::new(|| Err("EMFILE".into())))]);
        assert_eq!((m, b, failed.len()), (Method::Periodic, None, 1));
        let (m, ..) = select::<u8>(vec![(Method::FanotifyFilesystem, Box::new(|| Ok(0)))]);
        assert!(m.fanotify());
    }
}

/// Live tests on a real filesystem (a temporary folder): the chosen method must report a
/// created, renamed and deleted File within a few ticks.
#[cfg(test)]
mod live_tests {
    use super::*;

    fn temp() -> PathBuf {
        let mut r = [0u8; 8];
        let _ = getrandom::fill(&mut r);
        let d = std::env::temp_dir().join(format!("findex-watch-{}", u64::from_le_bytes(r)));
        let _ = std::fs::create_dir_all(d.join("sub"));
        d
    }

    fn poll(root: &Path, cursor: &mut Vec<u8>, want: impl Fn(&[Change]) -> bool) -> bool {
        let mut seen = Vec::new();
        for _ in 0..40 {
            std::thread::sleep(Duration::from_millis(100));
            if let Ok(Some((changes, next))) = read_changes(root, cursor) {
                *cursor = next;
                seen.extend(changes);
                if want(&seen) {
                    return true;
                }
            }
        }
        false
    }

    #[test]
    fn watch_reports_create_rename_and_delete() {
        let root = temp();
        let mut emitted = Vec::new();
        let scanned = scan(&root, Mode::Active, &[], &mut |r| {
            emitted.push(r);
            Ok(())
        });
        let Ok(scanned) = scanned else {
            panic!("scan failed");
        };
        assert_eq!(scanned.count, 2);
        let mut cursor = scanned.cursor;
        let method = lock(&WATCHES).get(&root).map(|w| w.method);
        if method == Some(Method::Periodic) {
            eprintln!("no Watch method available here; live test skipped");
            return;
        }
        let file = root.join("sub").join("a.txt");
        let _ = std::fs::write(&file, b"x");
        let named = |n: &'static str| {
            move |cs: &[Change]| {
                cs.iter().any(|c| matches!(&c.kind, Some(change::Kind::Upsert(r)) if r.name.as_ref().is_some_and(|x| x.bytes == n.as_bytes())))
            }
        };
        assert!(poll(&root, &mut cursor, named("a.txt")), "create not seen");
        let _ = std::fs::rename(&file, root.join("b.txt"));
        assert!(poll(&root, &mut cursor, named("b.txt")), "rename not seen");
        let _ = std::fs::remove_file(root.join("b.txt"));
        let deleted = |cs: &[Change]| {
            cs.iter()
                .any(|c| matches!(c.kind, Some(change::Kind::DeleteLocalId(_))))
        };
        assert!(poll(&root, &mut cursor, deleted), "delete not seen");
        lock(&WATCHES).remove(&root);
        let _ = std::fs::remove_dir_all(&root);
    }
}
