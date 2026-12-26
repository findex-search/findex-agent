//! ext2/3/4 and btrfs superblocks, read straight from the block device (read-only, like
//! `dumpe2fs -h` and `btrfs inspect-internal dump-super`): state, times, mount counts, features
//! and geometry of ext4, and the per-device item of each btrfs member. Needs read access to the
//! device (root, or a container given the disk read-only, where the partition is read at its
//! offset on the whole disk). Unreadable devices just leave the keys out.

use std::io::{Read as _, Seek as _, SeekFrom};

use crate::props::Props;

/// `len` bytes at `offset` of the block device the kernel calls `device`, or nothing.
pub(crate) fn read_at(device: &str, offset: u64, len: usize) -> Option<Vec<u8>> {
    let mut f = crate::blockdev::open(device)?;
    f.seek(SeekFrom::Start(offset)).ok()?;
    let mut buf = vec![0u8; len];
    f.read_exact(&mut buf).ok()?;
    Some(buf)
}

/// The bytes of a filesystem structure at `offset` inside the partition: from the partition
/// device when it opens, else from the whole disk at the partition's offset.
pub(crate) fn read_fs(p: &Props, partition: &str, offset: u64, len: usize) -> Option<Vec<u8>> {
    read_at(partition, offset, len).or_else(|| {
        let disk = p.get_text("disk.device")?;
        let start = u64::try_from(p.get_int("partition.offset_bytes")?).ok()?;
        start
            .checked_add(offset)
            .and_then(|o| read_at(disk, o, len))
    })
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

/// A NUL-padded string field.
fn c_str(b: &[u8], at: usize, len: usize) -> String {
    let f = b.get(at..at + len).unwrap_or_default();
    let end = f.iter().position(|&c| c == 0).unwrap_or(f.len());
    String::from_utf8_lossy(&f[..end]).into_owned()
}

/// Where the ext superblock starts and how long it is.
pub(crate) const EXT_OFFSET: u64 = 1024;
pub(crate) const EXT_LEN: usize = 1024;

/// ext feature bits as `dumpe2fs` names them: (field offset, bit, name).
const EXT_FEATURES: &[(usize, u32, &str)] = &[
    (0x5c, 0x1, "dir_prealloc"),
    (0x5c, 0x2, "imagic_inodes"),
    (0x5c, 0x4, "has_journal"),
    (0x5c, 0x8, "ext_attr"),
    (0x5c, 0x10, "resize_inode"),
    (0x5c, 0x20, "dir_index"),
    (0x5c, 0x200, "sparse_super2"),
    (0x5c, 0x400, "fast_commit"),
    (0x5c, 0x800, "stable_inodes"),
    (0x5c, 0x1000, "orphan_file"),
    (0x60, 0x1, "compression"),
    (0x60, 0x2, "filetype"),
    (0x60, 0x4, "needs_recovery"),
    (0x60, 0x8, "journal_dev"),
    (0x60, 0x10, "meta_bg"),
    (0x60, 0x40, "extent"),
    (0x60, 0x80, "64bit"),
    (0x60, 0x100, "mmp"),
    (0x60, 0x200, "flex_bg"),
    (0x60, 0x400, "ea_inode"),
    (0x60, 0x1000, "dirdata"),
    (0x60, 0x2000, "metadata_csum_seed"),
    (0x60, 0x4000, "large_dir"),
    (0x60, 0x8000, "inline_data"),
    (0x60, 0x10000, "encrypt"),
    (0x60, 0x20000, "casefold"),
    (0x64, 0x1, "sparse_super"),
    (0x64, 0x2, "large_file"),
    (0x64, 0x8, "huge_file"),
    (0x64, 0x10, "uninit_bg"),
    (0x64, 0x20, "dir_nlink"),
    (0x64, 0x40, "extra_isize"),
    (0x64, 0x100, "quota"),
    (0x64, 0x200, "bigalloc"),
    (0x64, 0x400, "metadata_csum"),
    (0x64, 0x1000, "read-only"),
    (0x64, 0x2000, "project"),
    (0x64, 0x8000, "verity"),
    (0x64, 0x10000, "orphan_present"),
];

/// A superblock time: 32-bit seconds plus (64bit filesystems) a high byte.
fn ext_time(sb: &[u8], lo: usize, hi: usize) -> Option<i64> {
    let t = i64::from(u32_at(sb, lo)?) | (i64::from(*sb.get(hi)?) << 32);
    (t > 0).then_some(t)
}

/// The ext2/3/4 superblock (1024 bytes, as read at offset 1024) into `fs.*` / `fs.ext4.*`.
/// Generic keys `statvfs` already set win.
pub(crate) fn ext4(p: &mut Props, sb: &[u8]) {
    if u16_at(sb, 0x38) != Some(0xef53) {
        return;
    }
    if !p.has("fs.uuid")
        && let Some(u) = guid_at_be(sb, 0x68)
    {
        p.text("fs.uuid", &u);
    }
    if let Some(state) = u16_at(sb, 0x3a) {
        let s = if state & 0x2 != 0 {
            "errors"
        } else if state & 0x1 != 0 {
            "clean"
        } else {
            "not_clean"
        };
        p.text("fs.ext4.state", s);
    }
    p.text("fs.ext4.last_mounted_on", &c_str(sb, 0x88, 64));
    for (lo, hi, key) in [
        (0x108, 0x276, "fs.created_at"),
        (0x2c, 0x275, "fs.ext4.last_mount_at"),
        (0x30, 0x274, "fs.ext4.last_write_at"),
        (0x40, 0x277, "fs.ext4.last_checked_at"),
    ] {
        if let Some(t) = ext_time(sb, lo, hi) {
            p.time_secs(key, t);
        }
    }
    if let Some(n) = u16_at(sb, 0x34) {
        p.uint("fs.ext4.mount_count", n.into());
    }
    // Signed; -1 (or 0) = mount-count checking off, which is how it's reported.
    if let Some(n) = u16_at(sb, 0x36) {
        p.int("fs.ext4.max_mount_count", i64::from(n.cast_signed()));
    }
    let features: Vec<&str> = EXT_FEATURES
        .iter()
        .filter(|(at, bit, _)| u32_at(sb, *at).is_some_and(|f| f & bit != 0))
        .map(|(_, _, n)| *n)
        .collect();
    p.text("fs.ext4.features", &features.join(" "));
    if !p.has("fs.block_bytes")
        && let Some(log) = u32_at(sb, 0x18).filter(|&l| l < 22)
    {
        p.uint("fs.block_bytes", 1024u64 << log);
    }
    if let Some(n) = u16_at(sb, 0x58) {
        p.uint("fs.ext4.inode_bytes", n.into());
    }
    if !p.has("fs.inodes_count") {
        if let Some(n) = u32_at(sb, 0x0) {
            p.uint("fs.inodes_count", n.into());
        }
        if let Some(n) = u32_at(sb, 0x10) {
            p.uint("fs.inodes_free_count", n.into());
        }
    }
    let is_64bit = u32_at(sb, 0x60).is_some_and(|f| f & 0x80 != 0);
    if let Some(lo) = u32_at(sb, 0x8) {
        let hi = if is_64bit {
            u32_at(sb, 0x154).unwrap_or(0)
        } else {
            0
        };
        p.uint(
            "fs.ext4.reserved_blocks_count",
            u64::from(lo) | (u64::from(hi) << 32),
        );
    }
}

/// A UUID stored as 16 big-endian bytes (ext, btrfs), lowercase and dashed.
pub(crate) fn guid_at_be(b: &[u8], at: usize) -> Option<String> {
    let g = b.get(at..at + 16)?;
    if g.iter().all(|&x| x == 0) {
        return None;
    }
    let h = g.iter().fold(String::new(), |mut t, x| {
        use std::fmt::Write as _;
        let _ = write!(t, "{x:02x}");
        t
    });
    Some(format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    ))
}

/// Where the primary btrfs superblock starts and how much of it matters here.
pub(crate) const BTRFS_OFFSET: u64 = 0x1_0000;
pub(crate) const BTRFS_LEN: usize = 0x1000;

/// One btrfs member's superblock: its device item as `fs.btrfs.device.<devid>.{uuid,size_bytes,
/// used_bytes}`, plus `fs.uuid` (the fsid) when not known yet. Returns the devid.
pub(crate) fn btrfs_device(p: &mut Props, sb: &[u8]) -> Option<u64> {
    // `struct btrfs_dev_item` @0xc9: devid, total_bytes, bytes_used, …, uuid @+66.
    const ITEM: usize = 0xc9;
    if sb.get(0x40..0x48) != Some(b"_BHRfS_M") {
        return None;
    }
    if !p.has("fs.uuid")
        && let Some(u) = guid_at_be(sb, 0x20)
    {
        p.text("fs.uuid", &u);
    }
    let devid = u64_at(sb, ITEM)?;
    let key = |k: &str| format!("fs.btrfs.device.{devid}.{k}");
    if let Some(n) = u64_at(sb, ITEM + 8) {
        p.uint(&key("size_bytes"), n);
    }
    if let Some(n) = u64_at(sb, ITEM + 16) {
        p.uint(&key("used_bytes"), n);
    }
    if let Some(u) = guid_at_be(sb, ITEM + 66) {
        p.text(&key("uuid"), &u);
    }
    Some(devid)
}

/// btrfs feature flags as sysfs names them (`/sys/fs/btrfs/<fsid>/features`), uppercased the
/// way the kernel headers spell them: `COMPRESS_ZSTD, NO_HOLES, …`.
pub(crate) fn btrfs_features(names: &[String]) -> String {
    let mut v: Vec<String> = names.iter().map(|n| n.to_ascii_uppercase()).collect();
    v.sort();
    v.join(", ")
}

#[cfg(test)]
mod tests {
    use findex_proto::v1::property_value::Kind;

    use super::*;

    fn put(b: &mut [u8], at: usize, bytes: &[u8]) {
        b[at..at + bytes.len()].copy_from_slice(bytes);
    }

    #[test]
    fn ext4_superblock_fields() {
        let mut sb = vec![0u8; EXT_LEN];
        put(&mut sb, 0x0, &65_536u32.to_le_bytes());
        put(&mut sb, 0x8, &1_000u32.to_le_bytes());
        put(&mut sb, 0x10, &60_000u32.to_le_bytes());
        put(&mut sb, 0x18, &2u32.to_le_bytes());
        put(&mut sb, 0x2c, &1_700_000_100u32.to_le_bytes());
        put(&mut sb, 0x30, &1_700_000_200u32.to_le_bytes());
        put(&mut sb, 0x34, &7u16.to_le_bytes());
        put(&mut sb, 0x36, &(-1i16).to_le_bytes());
        put(&mut sb, 0x38, &0xef53u16.to_le_bytes());
        put(&mut sb, 0x3a, &1u16.to_le_bytes());
        put(&mut sb, 0x58, &256u16.to_le_bytes());
        put(&mut sb, 0x5c, &0x4u32.to_le_bytes());
        put(&mut sb, 0x60, &(0x40u32 | 0x80).to_le_bytes());
        put(&mut sb, 0x64, &0x400u32.to_le_bytes());
        put(&mut sb, 0x68, &[0x11; 16]);
        put(&mut sb, 0x88, b"/mnt/data");
        put(&mut sb, 0x108, &1_600_000_000u32.to_le_bytes());
        put(&mut sb, 0x154, &1u32.to_le_bytes());
        let mut p = Props::default();
        p.uint("fs.block_bytes", 4096);
        ext4(&mut p, &sb);
        assert_eq!(
            p.get_text("fs.uuid"),
            Some("11111111-1111-1111-1111-111111111111")
        );
        assert_eq!(p.get_text("fs.ext4.state"), Some("clean"));
        assert_eq!(p.get_text("fs.ext4.last_mounted_on"), Some("/mnt/data"));
        assert_eq!(
            p.get("fs.created_at"),
            Some(&Kind::TimeNs(1_600_000_000_000_000_000))
        );
        assert_eq!(
            p.get("fs.ext4.last_write_at"),
            Some(&Kind::TimeNs(1_700_000_200_000_000_000))
        );
        assert!(!p.has("fs.ext4.last_checked_at"), "zero = never");
        assert_eq!(p.get_int("fs.ext4.mount_count"), Some(7));
        assert_eq!(p.get_int("fs.ext4.max_mount_count"), Some(-1));
        assert_eq!(
            p.get_text("fs.ext4.features"),
            Some("has_journal extent 64bit metadata_csum")
        );
        assert_eq!(p.get_int("fs.block_bytes"), Some(4096), "statvfs wins");
        assert_eq!(p.get_int("fs.ext4.inode_bytes"), Some(256));
        assert_eq!(p.get_int("fs.inodes_count"), Some(65_536));
        assert_eq!(p.get_int("fs.inodes_free_count"), Some(60_000));
        assert_eq!(
            p.get_int("fs.ext4.reserved_blocks_count"),
            Some((1i64 << 32) + 1_000)
        );
    }

    #[test]
    fn ext4_needs_its_magic() {
        let mut p = Props::default();
        ext4(&mut p, &[0u8; EXT_LEN]);
        assert!(!p.has("fs.ext4.state"));
        let mut sb = vec![0u8; EXT_LEN];
        put(&mut sb, 0x38, &0xef53u16.to_le_bytes());
        put(&mut sb, 0x3a, &3u16.to_le_bytes());
        ext4(&mut p, &sb);
        assert_eq!(p.get_text("fs.ext4.state"), Some("errors"));
    }

    #[test]
    fn btrfs_device_item() {
        let mut sb = vec![0u8; BTRFS_LEN];
        put(&mut sb, 0x20, &[0xab; 16]);
        put(&mut sb, 0x40, b"_BHRfS_M");
        put(&mut sb, 0xc9, &2u64.to_le_bytes());
        put(&mut sb, 0xc9 + 8, &1_000_000u64.to_le_bytes());
        put(&mut sb, 0xc9 + 16, &400_000u64.to_le_bytes());
        put(&mut sb, 0xc9 + 66, &[0xcd; 16]);
        let mut p = Props::default();
        assert_eq!(btrfs_device(&mut p, &sb), Some(2));
        assert_eq!(
            p.get_text("fs.uuid"),
            Some("abababab-abab-abab-abab-abababababab")
        );
        assert_eq!(p.get_int("fs.btrfs.device.2.size_bytes"), Some(1_000_000));
        assert_eq!(p.get_int("fs.btrfs.device.2.used_bytes"), Some(400_000));
        assert_eq!(
            p.get_text("fs.btrfs.device.2.uuid"),
            Some("cdcdcdcd-cdcd-cdcd-cdcd-cdcdcdcdcdcd")
        );
        assert_eq!(btrfs_device(&mut p, &[0u8; BTRFS_LEN]), None);
    }

    #[test]
    fn btrfs_feature_names() {
        let names = ["no_holes".to_owned(), "compress_zstd".to_owned()];
        assert_eq!(btrfs_features(&names), "COMPRESS_ZSTD, NO_HOLES");
    }
}
