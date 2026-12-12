//! Parsers for the Windows storage structures [`crate::windisk`] reads, turning them into Volume
//! Properties. Plain byte parsing, so it builds and is tested on every platform. Offsets are those
//! of the x64 layouts in `winioctl.h`.
// Elsewhere only the tests use it; some parsers have none yet.
#![cfg_attr(not(windows), allow(dead_code))]

use crate::props::Props;

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at + 4)
        .and_then(|s| s.try_into().ok())
        .map(u32::from_le_bytes)
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    b.get(at..at + 2)
        .and_then(|s| s.try_into().ok())
        .map(u16::from_le_bytes)
}

fn i16_at(b: &[u8], at: usize) -> Option<i16> {
    b.get(at..at + 2)
        .and_then(|s| s.try_into().ok())
        .map(i16::from_le_bytes)
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    b.get(at..at + 8)
        .and_then(|s| s.try_into().ok())
        .map(u64::from_le_bytes)
}

/// The NUL-terminated ASCII string at the offset stored at `field` (0 = absent).
fn c_string_at(b: &[u8], field: usize) -> String {
    let Some(off) = u32_at(b, field).filter(|&o| o != 0) else {
        return String::new();
    };
    let Some(rest) = b.get(off as usize..) else {
        return String::new();
    };
    let end = rest.iter().position(|&c| c == 0).unwrap_or(rest.len());
    String::from_utf8_lossy(&rest[..end]).trim().to_owned()
}

/// A GUID at `at` in its usual lowercase form (`ebd0a0a2-b9e5-4433-87c0-68b6b72699c7`).
pub(crate) fn guid_at(b: &[u8], at: usize) -> Option<String> {
    let g = b.get(at..at + 16)?;
    let d1 = u32_at(g, 0)?;
    let d2 = u16_at(g, 4)?;
    let d3 = u16_at(g, 6)?;
    let tail = g[10..16].iter().fold(String::new(), |mut t, x| {
        use std::fmt::Write as _;
        let _ = write!(t, "{x:02x}");
        t
    });
    Some(format!(
        "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{tail}",
        g[8], g[9]
    ))
}

/// UTF-16 text up to the first NUL.
pub(crate) fn utf16(b: &[u16]) -> String {
    String::from_utf16_lossy(&b[..b.iter().position(|&c| c == 0).unwrap_or(b.len())])
}

/// `STORAGE_BUS_TYPE` as a bus name.
pub(crate) fn bus_name(t: u32) -> &'static str {
    match t {
        1 | 9 | 10 => "scsi",
        2 | 3 | 11 => "sata",
        7 => "usb",
        12 => "sd",
        13 => "emmc",
        14..=16 => "virtual",
        17 => "nvme",
        19 => "ufs",
        _ => "",
    }
}

/// `STORAGE_DEVICE_DESCRIPTOR`: `RemovableMedia` @10, vendor/product/revision/serial offsets
/// @12/16/20/24, `BusType` @28.
pub(crate) fn device_descriptor(p: &mut Props, b: &[u8]) {
    p.text("disk.vendor", &c_string_at(b, 12));
    p.text("disk.model", &c_string_at(b, 16));
    p.text("disk.firmware", &c_string_at(b, 20));
    p.text("disk.serial", &c_string_at(b, 24));
    if let Some(&r) = b.get(10) {
        p.flag("disk.removable", r != 0);
    }
    if let Some(bus) = u32_at(b, 28) {
        p.text("disk.bus", bus_name(bus));
    }
}

/// `STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR`: `BytesPerLogicalSector` @16, `BytesPerPhysicalSector` @20.
pub(crate) fn access_alignment(p: &mut Props, b: &[u8]) {
    if let Some(n) = u32_at(b, 16).filter(|&n| n > 0) {
        p.uint("disk.logical_sector_bytes", n.into());
    }
    if let Some(n) = u32_at(b, 20).filter(|&n| n > 0) {
        p.uint("disk.physical_sector_bytes", n.into());
    }
}

/// `STORAGE_TEMPERATURE_DATA_DESCRIPTOR`: `InfoCount` @12, first `STORAGE_TEMPERATURE_INFO` @24
/// with its Temperature (°C) @26.
pub(crate) fn temperature(p: &mut Props, b: &[u8]) {
    if i16_at(b, 12).is_some_and(|c| c > 0)
        && let Some(t) = i16_at(b, 26)
    {
        p.float("disk.temperature_c", f64::from(t));
    }
}

/// `VOLUME_DISK_EXTENTS`: count @0, then `DISK_EXTENT`s of 24 bytes from @8 (`DiskNumber` @0,
/// `StartingOffset` @8, `ExtentLength` @16). Returns the first extent's disk number.
pub(crate) fn disk_extents(p: &mut Props, b: &[u8]) -> Option<u32> {
    let count = u32_at(b, 0)?;
    let disk = u32_at(b, 8)?;
    p.uint("disk.number", disk.into());
    if count > 1 {
        // A spanned or striped (dynamic disk) volume: the offset of one piece means little.
        p.uint("partition.extents_count", count.into());
    } else if let Some(off) = u64_at(b, 16) {
        p.uint("partition.offset_bytes", off);
    }
    Some(disk)
}

/// `PARTITION_INFORMATION_EX`: style @0, `StartingOffset` @8, `PartitionLength` @16, number @24,
/// `IsServicePartition` @29, then the MBR (type @32, boot @33, id @40) or GPT (type @32, id @48,
/// attributes @64, name @72, 36 UTF-16 units) part.
pub(crate) fn partition_info(p: &mut Props, b: &[u8]) {
    let Some(style) = u32_at(b, 0) else {
        return;
    };
    p.text(
        "partition.style",
        match style {
            0 => "mbr",
            1 => "gpt",
            _ => "raw",
        },
    );
    if let Some(off) = u64_at(b, 8) {
        p.uint("partition.offset_bytes", off);
    }
    if let Some(len) = u64_at(b, 16) {
        p.uint("partition.size_bytes", len);
    }
    if let Some(n) = u32_at(b, 24).filter(|&n| n > 0) {
        p.uint("partition.number", n.into());
    }
    if let Some(&s) = b.get(29) {
        p.flag("partition.service", s != 0);
    }
    match style {
        0 => {
            if let Some(&t) = b.get(32) {
                p.int("partition.mbr_type", t.into());
            }
            if let Some(&boot) = b.get(33) {
                p.flag("partition.bootable", boot != 0);
            }
        }
        1 => {
            if let Some(g) = guid_at(b, 32) {
                p.text("partition.type_guid", &g);
            }
            if let Some(g) = guid_at(b, 48) {
                p.text("partition.guid", &g);
            }
            if let Some(a) = u64_at(b, 64) {
                p.uint("partition.gpt_attributes", a);
            }
            if let Some(name) = b.get(72..144) {
                let units: Vec<u16> = name
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes(*c))
                    .collect();
                p.text("partition.name", &utf16(&units));
            }
        }
        _ => {}
    }
}

/// `DISK_GEOMETRY_EX`: `DiskSize` @24.
pub(crate) fn geometry(p: &mut Props, b: &[u8]) {
    if let Some(n) = u64_at(b, 24).filter(|&n| n > 0) {
        p.uint("disk.size_bytes", n);
    }
}

/// `NTFS_VOLUME_DATA_BUFFER` (96 bytes) and the `NTFS_EXTENDED_VOLUME_DATA` after it.
pub(crate) fn ntfs_volume_data(p: &mut Props, b: &[u8]) {
    for (at, key) in [
        (16, "fs.ntfs.total_clusters_count"),
        (24, "fs.ntfs.free_clusters_count"),
        (32, "fs.ntfs.reserved_clusters_count"),
        (56, "fs.ntfs.mft_bytes"),
        (64, "fs.ntfs.mft_start_lcn"),
        (72, "fs.ntfs.mft_mirror_start_lcn"),
        (80, "fs.ntfs.mft_zone_start_lcn"),
        (88, "fs.ntfs.mft_zone_end_lcn"),
    ] {
        if let Some(n) = u64_at(b, at) {
            p.uint(key, n);
        }
    }
    for (at, key) in [
        (40, "fs.ntfs.sector_bytes"),
        (44, "fs.cluster_bytes"),
        (48, "fs.ntfs.file_record_bytes"),
    ] {
        if let Some(n) = u32_at(b, at).filter(|&n| n > 0) {
            p.uint(key, n.into());
        }
    }
    // Extended data: `ByteCount` @96, `MajorVersion` @100, `MinorVersion` @102.
    if u32_at(b, 96).is_some_and(|n| n >= 8) {
        if let Some(v) = u16_at(b, 100) {
            p.int("fs.ntfs.version_major", v.into());
        }
        if let Some(v) = u16_at(b, 102) {
            p.int("fs.ntfs.version_minor", v.into());
        }
    }
}

/// `GetVolumeInformationW` flags worth a key of their own (the raw word is `fs.flags`).
pub(crate) fn fs_flags(p: &mut Props, flags: u32) {
    p.uint("fs.flags", flags.into());
    for (bit, key) in [
        (0x0000_0001, "fs.case_sensitive"),
        (0x0000_0010, "fs.compression"),
        (0x0002_0000, "fs.encryption"),
        (0x0008_0000, "fs.read_only"),
    ] {
        p.flag(key, flags & bit != 0);
    }
}

#[cfg(test)]
mod tests {
    use findex_proto::v1::property_value::Kind;

    use super::*;

    #[test]
    fn gpt_partition() {
        let mut b = vec![0u8; 144];
        b[0] = 1; // GPT
        b[8..16].copy_from_slice(&1_048_576u64.to_le_bytes());
        b[16..24].copy_from_slice(&500_000_000_000u64.to_le_bytes());
        b[24] = 3;
        // Basic data partition type.
        b[32..48].copy_from_slice(&[
            0xa2, 0xa0, 0xd0, 0xeb, 0xe5, 0xb9, 0x33, 0x44, 0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26,
            0x99, 0xc7,
        ]);
        for (i, c) in "Data".encode_utf16().enumerate() {
            b[72 + 2 * i..74 + 2 * i].copy_from_slice(&c.to_le_bytes());
        }
        let mut p = Props::default();
        partition_info(&mut p, &b);
        assert_eq!(p.get_text("partition.style"), Some("gpt"));
        assert_eq!(
            p.get_text("partition.type_guid"),
            Some("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7")
        );
        assert_eq!(p.get_int("partition.offset_bytes"), Some(1_048_576));
        assert_eq!(p.get_int("partition.number"), Some(3));
        assert_eq!(p.get_text("partition.name"), Some("Data"));
    }

    #[test]
    fn mbr_partition_and_extents() {
        let mut b = vec![0u8; 144];
        b[32] = 0x07;
        b[33] = 1;
        let mut p = Props::default();
        partition_info(&mut p, &b);
        assert_eq!(p.get_text("partition.style"), Some("mbr"));
        assert_eq!(p.get_int("partition.mbr_type"), Some(7));
        assert_eq!(p.get("partition.bootable"), Some(&Kind::Flag(true)));

        let mut e = vec![0u8; 32];
        e[0] = 1;
        e[8] = 2;
        e[16..24].copy_from_slice(&4096u64.to_le_bytes());
        let mut p = Props::default();
        assert_eq!(disk_extents(&mut p, &e), Some(2));
        assert_eq!(p.get_int("partition.offset_bytes"), Some(4096));
    }

    #[test]
    fn ntfs_data_and_descriptor() {
        let mut b = vec![0u8; 112];
        b[44..48].copy_from_slice(&4096u32.to_le_bytes());
        b[48..52].copy_from_slice(&1024u32.to_le_bytes());
        b[56..64].copy_from_slice(&(512u64 << 20).to_le_bytes());
        b[96..100].copy_from_slice(&32u32.to_le_bytes());
        b[100] = 3;
        b[102] = 1;
        let mut p = Props::default();
        ntfs_volume_data(&mut p, &b);
        assert_eq!(p.get_int("fs.cluster_bytes"), Some(4096));
        assert_eq!(p.get_int("fs.ntfs.file_record_bytes"), Some(1024));
        assert_eq!(p.get_int("fs.ntfs.mft_bytes"), Some(512 << 20));
        assert_eq!(p.get_int("fs.ntfs.version_minor"), Some(1));

        let mut d = vec![0u8; 64];
        d[10] = 1;
        d[16] = 40;
        d[28] = 17;
        d[40..50].copy_from_slice(b"Example X\0");
        let mut p = Props::default();
        device_descriptor(&mut p, &d);
        assert_eq!(p.get_text("disk.model"), Some("Example X"));
        assert_eq!(p.get_text("disk.bus"), Some("nvme"));
        assert!(!p.has("disk.serial"));
    }
}
