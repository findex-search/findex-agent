//! What a filesystem can be trusted with, by name (as Windows or `/proc/self/mountinfo` names
//! it). Pure, so it is tested on every platform.
//!
//! **Folder mtime reliable**: a Folder's modification time moves whenever a child is created,
//! deleted or renamed. Only then may a Sweep or Reconcile skip a Folder whose mtime is unchanged
//! (or re-list only Folders whose change stamp moved). FAT, exFAT, network filesystems and
//! anything unknown must list every Folder (docs/research/fast-enumeration-non-ntfs.md §2.3).
#![cfg_attr(not(target_os = "linux"), allow(dead_code))] // Linux Gap recovery; tested everywhere

/// Filesystems whose Folder modification time reliably follows changes to the children.
const MTIME_RELIABLE: &[&str] = &["ntfs", "refs", "ext4", "ext3", "ext2", "xfs", "btrfs"];

/// Whether a Folder's mtime moves on every child change on `filesystem` (`NTFS`, `ext4`, …,
/// any case). False for FAT, exFAT, network and unknown filesystems.
pub(crate) fn folder_mtime_reliable(filesystem: &str) -> bool {
    let fs = filesystem.trim().to_ascii_lowercase();
    MTIME_RELIABLE.contains(&fs.as_str())
}

#[cfg(test)]
mod tests {
    use super::folder_mtime_reliable;

    #[test]
    fn reliable_only_on_journaling_posix_and_ntfs_like_filesystems() {
        for fs in ["NTFS", "ReFS", "ext4", "XFS", "btrfs", "ext3"] {
            assert!(folder_mtime_reliable(fs), "{fs}");
        }
        for fs in [
            "FAT32",
            "FAT",
            "exFAT",
            "vfat",
            "msdos",
            "cifs",
            "smb3",
            "nfs",
            "nfs4",
            "fuse",
            "",
            "zfs",
            "Btrfs-ish",
        ] {
            assert!(!folder_mtime_reliable(fs), "{fs}");
        }
    }
}
