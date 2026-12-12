//! Folder walks with the filesystem's own file ids as Local IDs, for Windows filesystems that
//! keep them stable across renames: `ReFS` (128-bit ids, the same ones its USN journal reports)
//! and `WinBtrfs` (subvolume + inode). A rename then moves the Entry instead of deleting it and
//! adding a new one. FAT and exFAT synthesize ids from directory positions, so they keep the
//! path-hash ids of `winwalk`. Listing uses `FileIdExtdDirectoryInformation`: id, size, times
//! and attributes per Entry in one call.
#![cfg_attr(not(windows), allow(dead_code))] // the pure part is tested everywhere

/// Whether `filesystem` (as Windows names it) gives file ids stable enough to be Local IDs.
pub(crate) fn real_ids(filesystem: &str) -> bool {
    ["refs", "btrfs"].contains(&filesystem.to_ascii_lowercase().as_str())
}

#[cfg(windows)]
pub(crate) use imp::{folder_id, probe, record_at, walk};

#[cfg(windows)]
mod imp {
    use std::os::windows::ffi::OsStrExt as _;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use findex_proto::v1::EntryRecord;

    use crate::dirinfo::DirEntry;
    use crate::idcache::Ids;
    use crate::scan::Mode;

    fn shown(p: &Path) -> String {
        p.to_string_lossy().into_owned()
    }

    /// The Name bytes `Ids` keys on: UTF-16LE.
    pub(crate) fn name_bytes(name: &[u16]) -> Vec<u8> {
        name.iter().flat_map(|u| u.to_le_bytes()).collect()
    }

    /// Whether the root's listing carries real (non-zero) ids; otherwise the caller keeps
    /// path-hash ids.
    pub(crate) fn probe(root: &Path) -> bool {
        let mut buf = vec![0u64; 8 * 1024];
        let Ok(dir) = crate::ntfs::open_dir(&shown(root)) else {
            return false;
        };
        match crate::ntfs::read_dir(&dir, true, &mut buf) {
            Ok(Some(batch)) => batch.iter().all(|e| e.file_id != 0),
            Ok(None) => crate::ntfs::stat_path(&shown(root)).is_ok_and(|(_, id)| id != 0),
            Err(_) => false,
        }
    }

    /// The record of the Entry at `path` (its own id from `FileIdInfo`), under `parent`.
    pub(crate) fn record_at(path: &Path, parent: u64) -> Option<(EntryRecord, bool, u64)> {
        let (st, id) = crate::ntfs::stat_path(&shown(path)).ok()?;
        let entry = DirEntry {
            file_id: crate::usn::fold_id(id),
            name: path.file_name()?.encode_wide().collect(),
            attributes: st.attributes,
            reparse_tag: st.reparse_tag,
            size: st.size,
            created: st.created,
            modified: st.modified,
        };
        Some((entry.record(parent), entry.descend(), entry.file_id))
    }

    /// The Local ID of Folder `dir`: 0 for the top of a whole volume (not an Entry).
    pub(crate) fn folder_id(root: &Path, dir: &Path, whole_volume: bool) -> Option<u64> {
        if whole_volume && dir == root {
            return Some(0);
        }
        crate::ntfs::stat_path(&shown(dir))
            .ok()
            .map(|(_, id)| crate::usn::fold_id(id))
    }

    /// Walks `from` (the Index Root or a Folder below it, whose parent Local ID is
    /// `from_parent`), emitting every Entry except the `excludes` subtrees and remembering
    /// Local IDs by Name. Never enters links, reparse or on-demand folders. Returns the Entries
    /// emitted and the unreadable Folders skipped.
    ///
    /// # Errors
    /// `from` can't be listed, an Entry has no id, or `emit` fails.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn walk(
        root: &Path,
        from: &Path,
        from_parent: u64,
        whole_volume: bool,
        mode: Mode,
        excludes: &[PathBuf],
        ids: &mut Ids,
        emit: &mut dyn FnMut(EntryRecord) -> anyhow::Result<()>,
    ) -> anyhow::Result<(u64, u64)> {
        let (mut count, mut skipped) = (0u64, 0u64);
        let top = if whole_volume && from == root {
            0
        } else {
            let (rec, _, id) = record_at(from, from_parent)
                .ok_or_else(|| anyhow::anyhow!("can't read {}", from.display()))?;
            emit(rec)?;
            count += 1;
            id
        };
        let mut buf = vec![0u64; 8 * 1024]; // 64 KB
        let mut stack: Vec<(PathBuf, u64)> = vec![(from.to_path_buf(), top)];
        while let Some((dir_path, dir_id)) = stack.pop() {
            let dir = match crate::ntfs::open_dir(&shown(&dir_path)) {
                Ok(d) => d,
                Err(e) if dir_path == from => return Err(e.into()),
                Err(_) => {
                    skipped += 1;
                    continue;
                }
            };
            let mut restart = true;
            loop {
                let batch = match crate::ntfs::read_dir(&dir, restart, &mut buf) {
                    Ok(Some(b)) => b,
                    Ok(None) => break,
                    Err(e) if dir_path == from => return Err(e.into()),
                    Err(_) => {
                        skipped += 1;
                        break;
                    }
                };
                restart = false;
                for e in batch {
                    anyhow::ensure!(e.file_id != 0, "the filesystem reported no file id");
                    let child = dir_path.join(String::from_utf16_lossy(&e.name));
                    if excludes.iter().any(|x| child.starts_with(x)) {
                        continue;
                    }
                    ids.insert(dir_id, &name_bytes(&e.name), e.file_id);
                    if e.descend() {
                        stack.push((child, e.file_id));
                    }
                    emit(e.record(dir_id))?;
                    count += 1;
                }
            }
            if mode == Mode::Quiet {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        Ok((count, skipped))
    }
}

#[cfg(test)]
mod tests {
    use super::real_ids;

    #[test]
    fn only_refs_and_btrfs_use_their_own_ids() {
        for fs in ["ReFS", "Btrfs", "btrfs"] {
            assert!(real_ids(fs), "{fs}");
        }
        for fs in ["FAT32", "exFAT", "NTFS", ""] {
            assert!(!real_ids(fs), "{fs}");
        }
    }
}
