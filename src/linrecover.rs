//! btrfs Gap recovery by generation (docs/research/fast-enumeration-non-ntfs.md §4.2). A
//! fanotify Watch on btrfs writes a snapshot of its Local IDs by Name every
//! [`SNAPSHOT_EVERY`], stamped with the filesystem generation the Server already has. After a
//! restart, `BTRFS_IOC_TREE_SEARCH_V2` with `min_transid` = that generation + 1 finds the
//! changed inodes; only their Folders are re-listed (children missing from the snapshot are
//! deletes) instead of a full Reconcile. Any failure falls back to the full Reconcile, and the
//! log says why.

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::os::fd::AsFd as _;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use findex_proto::v1::{Change, EntryKind};

use crate::btrfs::{Delta, below_root, next_key, parse_items, returned_items, search_key};
use crate::idcache::{Ids, key, settle};
use crate::linwatch::{Cursor, Watch, delete, keep, upsert};
use crate::scan::{Stat, record};

/// `BTRFS_SUPER_MAGIC` (`statfs` `f_type`).
const BTRFS_MAGIC: i64 = 0x9123_683E;
/// How often a running Watch rewrites its snapshot.
const SNAPSHOT_EVERY: Duration = Duration::from_mins(10);
/// More changed Folders than this: a full Reconcile is about as cheap.
const MAX_FOLDERS: usize = 200_000;
const SNAP_MAGIC: &[u8; 8] = b"fdxbsnp1";
/// magic (8) + fsid (16) + generation, Watch, round (8 each).
const HEADER_LEN: usize = 48;

/// btrfs bookkeeping of a fanotify Watch.
#[derive(Debug)]
pub(crate) struct Btrfs {
    fsid: [u8; 16],
    /// The generation the Watch's state covers.
    pub(crate) generation: u64,
    pub(crate) dirty: bool,
    last_write: Option<Instant>,
}

impl Btrfs {
    /// Bookkeeping for `root` when it is on btrfs and the kernel reports generations.
    pub(crate) fn probe(root: &Path) -> Option<Self> {
        let fs = rustix::fs::statfs(root).ok()?;
        if fs.f_type != BTRFS_MAGIC || !crate::fscaps::folder_mtime_reliable("btrfs") {
            return None;
        }
        let dir = std::fs::File::open(root).ok()?;
        match crate::linsys::btrfs_fs_info(dir.as_fd()) {
            Ok((fsid, generation)) => Some(Self {
                fsid,
                generation,
                dirty: true,
                last_write: None,
            }),
            Err(e) => {
                tracing::info!(root = %root.display(), error = %e, "btrfs generation unavailable; restarts run a full Reconcile");
                None
            }
        }
    }

    /// The filesystem's current generation.
    pub(crate) fn read_generation(root: &Path) -> Option<u64> {
        let dir = std::fs::File::open(root).ok()?;
        crate::linsys::btrfs_fs_info(dir.as_fd())
            .ok()
            .map(|(_, g)| g)
    }
}

fn snapshot_path(root: &Path) -> Option<PathBuf> {
    let id = crate::scan::path_volume_id(root);
    Some(
        crate::linwatch::state_dir()?
            .join("btrfs")
            .join(format!("{id:016x}.snap")),
    )
}

fn header(b: &Btrfs, watch: u64, seq: u64) -> Vec<u8> {
    let mut h = SNAP_MAGIC.to_vec();
    h.extend_from_slice(&b.fsid);
    for w in [b.generation, watch, seq] {
        h.extend_from_slice(&w.to_le_bytes());
    }
    h
}

/// `(fsid, generation, watch, round)` from a snapshot header.
fn parse_header(h: &[u8]) -> Option<([u8; 16], u64, u64, u64)> {
    let rest = h.strip_prefix(SNAP_MAGIC)?;
    let w = |at: usize| -> Option<u64> {
        Some(u64::from_le_bytes(rest.get(at..at + 8)?.try_into().ok()?))
    };
    Some((rest.get(..16)?.try_into().ok()?, w(16)?, w(24)?, w(32)?))
}

/// Writes the snapshot when one is due. Runs at the start of a round, when the Watch's state
/// is exactly what the Server acknowledged.
pub(crate) fn maybe_snapshot(w: &mut Watch) {
    let (watch, seq) = (w.generation, w.seq);
    let Some(b) = &mut w.btrfs else {
        return;
    };
    if !b.dirty || b.last_write.is_some_and(|t| t.elapsed() < SNAPSHOT_EVERY) {
        return;
    }
    let Some(path) = snapshot_path(&w.root) else {
        return;
    };
    let bytes = w.ids.encode(&header(b, watch, seq));
    let tmp = path.with_extension("tmp");
    let written = path
        .parent()
        .map_or(Ok(()), std::fs::create_dir_all)
        .and_then(|()| std::fs::write(&tmp, &bytes))
        .and_then(|()| std::fs::rename(&tmp, &path));
    match written {
        Ok(()) => {
            b.dirty = false;
            b.last_write = Some(Instant::now());
        }
        Err(e) => {
            tracing::warn!(error = %e, "can't write the btrfs snapshot; a restart runs a full Reconcile");
            b.last_write = Some(Instant::now());
        }
    }
}

/// Changes since `c` for an Index Root without a running Watch (after a restart): the btrfs
/// delta when possible, else `None` (a full Reconcile). The log says why it fell back.
pub(crate) fn recover(root: &Path, c: Cursor) -> Option<(Vec<Change>, Vec<u8>)> {
    if c.btrfs_gen == 0 {
        return None;
    }
    match try_recover(root, c) {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(root = %root.display(), error = format!("{e:#}"), "btrfs Gap recovery failed; running a full Reconcile");
            None
        }
    }
}

/// Runs the tree search from `since` + 1 and returns the delta.
fn search(dir: &std::fs::File, since: u64) -> anyhow::Result<Delta> {
    let mut delta = Delta::default();
    let mut from = (crate::btrfs::FIRST_FREE_OBJECTID, 0, 0);
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        buf.resize(256 * 1024, 0);
        let k = search_key(from, since.saturating_add(1), 4096);
        let k = crate::linsys::btrfs_tree_search(dir.as_fd(), k, &mut buf)
            .context("BTRFS_IOC_TREE_SEARCH_V2 (needs CAP_SYS_ADMIN)")?;
        let n = returned_items(&k);
        if n == 0 {
            break;
        }
        let items = parse_items(&buf, n).context("malformed tree search result")?;
        delta.add(&items, since);
        anyhow::ensure!(
            delta.folders.len() <= MAX_FOLDERS,
            "too many changed folders"
        );
        match items.last().and_then(next_key) {
            Some(next) => from = next,
            None => break,
        }
    }
    anyhow::ensure!(delta.finish(), "a changed file has no parent reference");
    Ok(delta)
}

fn try_recover(root: &Path, c: Cursor) -> anyhow::Result<Option<(Vec<Change>, Vec<u8>)>> {
    let Some(path) = snapshot_path(root) else {
        return Ok(None);
    };
    let Ok(bytes) = std::fs::read(&path) else {
        tracing::info!(root = %root.display(), "no btrfs snapshot; running a full Reconcile");
        return Ok(None);
    };
    let (h, ids) = Ids::decode(&bytes, HEADER_LEN).context("damaged snapshot")?;
    let (fsid, since, watch, seq) = parse_header(h).context("damaged snapshot header")?;
    anyhow::ensure!(
        watch == c.watch && seq <= c.seq,
        "the snapshot doesn't match the server's cursor"
    );
    // The new Watch starts before the search, so nothing changing meanwhile is lost.
    let mut w = Watch::start(root, crate::linwatch::excludes())?;
    anyhow::ensure!(
        w.method.fanotify(),
        "needs a fanotify Watch (got {})",
        w.method.name()
    );
    let dir = std::fs::File::open(root)?;
    let (now_fsid, now) = crate::linsys::btrfs_fs_info(dir.as_fd())?;
    anyhow::ensure!(now_fsid == fsid, "another filesystem is mounted here now");
    let delta = search(&dir, since)?;
    w.ids = ids;
    let root_ino = Stat::from(&std::fs::metadata(root)?).ino;
    let root_rel = crate::linsys::btrfs_ino_lookup(dir.as_fd(), root_ino)?;
    let before = w.ids.children();
    let mut out = Vec::new();
    let mut dirs = HashMap::new();
    for &folder in &delta.folders {
        // A Folder deleted since has no path; its parent's listing reports it.
        let Ok(rel) = crate::linsys::btrfs_ino_lookup(dir.as_fd(), folder) else {
            continue;
        };
        let Some(below) = below_root(&rel, &root_rel) else {
            continue;
        };
        let path = if below.is_empty() {
            root.to_path_buf()
        } else {
            root.join(OsStr::from_bytes(below))
        };
        if !w.excluded(&path) {
            relist(&mut w, &path, before.get(&folder), &mut dirs, &mut out);
        }
    }
    let changes = settle(out);
    if let Some(b) = &mut w.btrfs {
        b.generation = now;
        b.dirty = true;
    }
    tracing::info!(root = %root.display(), folders = delta.folders.len(), changes = changes.len(), "btrfs Gap recovery: re-listed only the changed folders");
    let next = w.cursor().encode();
    keep(w);
    Ok(Some((changes, next)))
}

/// Re-lists one Folder: upserts it and every child, walks child Folders it didn't know (moved
/// in), and deletes children the snapshot had that are gone.
fn relist(
    w: &mut Watch,
    path: &Path,
    before: Option<&Vec<(u64, u64)>>,
    dirs: &mut HashMap<PathBuf, Option<u64>>,
    out: &mut Vec<Change>,
) {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    let st = Stat::from(&meta);
    if st.dev != w.dev {
        return;
    }
    let is_root = path == w.root;
    let parent = if is_root {
        Some(0)
    } else {
        path.parent().and_then(|p| w.folder_id(p, dirs))
    };
    let Some(parent) = parent else {
        return;
    };
    let name = crate::linwatch::name_of(path).to_vec();
    if !is_root {
        w.ids.insert(parent, &name, st.ino);
    }
    out.push(upsert(record(&name, &st, parent)));
    let Ok(listing) = std::fs::read_dir(path) else {
        return;
    };
    let known: HashSet<u64> = before.into_iter().flatten().map(|(k, _)| *k).collect();
    let mut seen = HashSet::new();
    for e in listing.flatten() {
        let child = e.path();
        let Ok(m) = std::fs::symlink_metadata(&child) else {
            continue;
        };
        let cst = Stat::from(&m);
        if cst.dev != w.dev || w.excluded(&child) {
            continue;
        }
        let cname = e.file_name();
        let cname = cname.as_bytes();
        seen.insert(key(st.ino, cname));
        if let Some(old) = w.ids.insert(st.ino, cname, cst.ino) {
            out.push(delete(old));
        }
        out.push(upsert(record(cname, &cst, st.ino)));
        if cst.kind == EntryKind::Folder && !known.contains(&key(st.ino, cname)) {
            out.extend(w.walk_subtree(&child, st.ino));
        }
    }
    for (k, id) in before.into_iter().flatten() {
        if !seen.contains(k) {
            out.push(delete(*id));
            w.ids.remove_key(*k);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_header_round_trips() {
        let b = Btrfs {
            fsid: [3; 16],
            generation: 77,
            dirty: true,
            last_write: None,
        };
        let h = header(&b, 5, 9);
        assert_eq!(h.len(), HEADER_LEN);
        assert_eq!(parse_header(&h), Some(([3; 16], 77, 5, 9)));
        assert_eq!(parse_header(&h[..40]), None);
        assert_eq!(parse_header(b"nope"), None);
    }
}
