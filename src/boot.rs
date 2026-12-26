//! Partition table and boot facts, the same on every platform: friendly partition type names
//! (`partition.type_name`), the GPT disk GUID and MBR boot code from the disk's first sectors
//! (`disk.partition_table_guid`, `disk.mbr_boot_code`; only when the raw disk is readable, as
//! root/SYSTEM), and the boot loaders on a mounted EFI System partition
//! (`partition.efi.bootloaders`). Everything is read-only: the disk is opened for reading and
//! nothing is ever mounted.

use std::fs;
use std::io::Read as _;
use std::path::Path;

use crate::props::Props;

/// GPT type of an EFI System partition.
const ESP_GUID: &str = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b";

/// A GUID in its on-disk mixed-endian layout at `b[at..at + 16]`, lowercase.
pub(crate) fn guid_at(b: &[u8], at: usize) -> Option<String> {
    let g = b.get(at..at + 16)?;
    let d1 = u32::from_le_bytes(g.get(0..4)?.try_into().ok()?);
    let d2 = u16::from_le_bytes(g.get(4..6)?.try_into().ok()?);
    let d3 = u16::from_le_bytes(g.get(6..8)?.try_into().ok()?);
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

/// The common name of a GPT partition type.
pub(crate) fn gpt_type_name(guid: &str) -> Option<&'static str> {
    let name = match guid.to_ascii_lowercase().as_str() {
        ESP_GUID => "EFI System",
        "21686148-6449-6e6f-744e-656564454649" => "BIOS boot",
        "024dee41-33e7-11d3-9d69-0008c781f39f" => "MBR partition scheme",
        "e3c9e316-0b5c-4db8-817d-f92df00215ae" => "Microsoft reserved",
        "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7" => "Microsoft basic data",
        "de94bba4-06d1-4d40-a16a-bfd50179d6ac" => "Windows recovery",
        "5808c8aa-7e8f-42e0-85d2-e1e90434cfb3" => "Microsoft LDM metadata",
        "af9b60a0-1431-4f62-bc68-3311714a69ad" => "Microsoft LDM data",
        "e75caf8f-f680-4cee-afa3-b001e56efc2d" => "Microsoft Storage Spaces",
        "0fc63daf-8483-4772-8e79-3d69d8477de4" => "Linux filesystem",
        "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f" => "Linux swap",
        "e6d6d379-f507-44c2-a23c-238f2a3df928" => "Linux LVM",
        "a19d880f-05fc-4d3b-a006-743f0f84911e" => "Linux RAID",
        "933ac7e1-2eb4-4f13-b844-0e14e2aef915" => "Linux home",
        "3b8f8425-20e0-4f3b-907f-1a25a76f98e8" => "Linux server data",
        "4f68bce3-e8cd-4db1-96e7-fbcaf984b709" => "Linux root (x86-64)",
        "44479540-f297-41b2-9af7-d131d5f0458a" => "Linux root (x86)",
        "b921b045-1df0-41c3-af44-4c6f280d3fae" => "Linux root (ARM64)",
        "69dad710-2ce4-4e3c-b16c-21a1d49abed3" => "Linux root (ARM)",
        "bc13c2ff-59e6-4262-a352-b275fd6f7172" => "Linux extended boot",
        "ca7d7ccb-63ed-4c53-861c-1742536059cc" => "Linux LUKS",
        "48465300-0000-11aa-aa11-00306543ecac" => "Apple HFS+",
        "7c3457ef-0000-11aa-aa11-00306543ecac" => "Apple APFS",
        "6a898cc3-1dd2-11b2-99a6-080020736631" => "ZFS",
        "516e7cb6-6ecf-11d6-8ff8-00022d09712b" => "FreeBSD UFS",
        "516e7cba-6ecf-11d6-8ff8-00022d09712b" => "FreeBSD ZFS",
        _ => return None,
    };
    Some(name)
}

/// The common name of an MBR partition type byte.
pub(crate) fn mbr_type_name(t: i64) -> Option<&'static str> {
    let name = match t {
        0x01 => "FAT12",
        0x04 | 0x06 => "FAT16",
        0x05 => "Extended",
        0x07 => "NTFS/exFAT",
        0x0b => "FAT32 (CHS)",
        0x0c => "FAT32 (LBA)",
        0x0e => "FAT16 (LBA)",
        0x0f => "Extended (LBA)",
        0x11 | 0x14 | 0x16 | 0x1b | 0x1c | 0x1e => "Hidden FAT",
        0x17 => "Hidden NTFS/exFAT",
        0x27 => "Windows recovery",
        0x42 => "Windows dynamic",
        0x82 => "Linux swap",
        0x83 => "Linux",
        0x85 => "Linux extended",
        0x8e => "Linux LVM",
        0xa5 => "FreeBSD",
        0xa8 => "Apple UFS",
        0xaf => "Apple HFS",
        0xee => "GPT protective",
        0xef => "EFI System",
        0xfd => "Linux RAID",
        _ => return None,
    };
    Some(name)
}

/// `partition.type_name` from `partition.type_guid` or `partition.mbr_type`.
pub(crate) fn type_name(p: &mut Props) {
    let name = p
        .get_text("partition.type_guid")
        .and_then(gpt_type_name)
        .or_else(|| p.get_int("partition.mbr_type").and_then(mbr_type_name));
    if let Some(n) = name {
        p.text("partition.type_name", n);
    }
}

/// Whether the partition is an EFI System partition.
fn is_esp(p: &Props) -> bool {
    p.get_text("partition.type_guid")
        .is_some_and(|g| g.eq_ignore_ascii_case(ESP_GUID))
        || p.get_int("partition.mbr_type") == Some(0xef)
}

/// `partition.efi.bootloaders` for an EFI System partition mounted at `root`.
pub(crate) fn efi_bootloaders(p: &mut Props, root: &Path) {
    if !is_esp(p) {
        return;
    }
    let Some(efi) = child_ci(root, "efi") else {
        return;
    };
    let mut dirs: Vec<(String, Vec<String>)> = fs::read_dir(&efi)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| {
            let files = fs::read_dir(e.path())
                .into_iter()
                .flatten()
                .flatten()
                .map(|f| f.file_name().to_string_lossy().to_ascii_lowercase())
                .collect();
            (e.file_name().to_string_lossy().into_owned(), files)
        })
        .collect();
    dirs.sort();
    let found = bootloaders(&dirs);
    if !found.is_empty() {
        p.text("partition.efi.bootloaders", &found.join(", "));
    }
}

/// `dir` (FAT is case-insensitive) below `parent`.
fn child_ci(parent: &Path, name: &str) -> Option<std::path::PathBuf> {
    fs::read_dir(parent)
        .ok()?
        .flatten()
        .find(|e| e.file_name().to_string_lossy().eq_ignore_ascii_case(name))
        .map(|e| e.path())
}

/// The boot loaders named by the folders of `\EFI` and their (lowercase) file names.
pub(crate) fn bootloaders(dirs: &[(String, Vec<String>)]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut add = |s: String| {
        if !out.contains(&s) {
            out.push(s);
        }
    };
    for (dir, files) in dirs {
        let lower = dir.to_ascii_lowercase();
        let has = |prefix: &str| {
            files.iter().any(|f| {
                f.starts_with(prefix)
                    && Path::new(f)
                        .extension()
                        .is_some_and(|e| e.eq_ignore_ascii_case("efi"))
            })
        };
        if lower == "microsoft" {
            add("Windows Boot Manager".to_owned());
        } else if lower == "systemd" || has("systemd-boot") {
            add("systemd-boot".to_owned());
        } else if lower == "limine" || has("limine") {
            add("Limine".to_owned());
        } else if lower == "refind" || has("refind") {
            add("rEFInd".to_owned());
        } else if has("grub") || has("shim") {
            add(format!("GRUB ({dir})"));
        } else if lower == "boot" && has("boot") {
            add("Fallback loader (\\EFI\\BOOT)".to_owned());
        }
    }
    out
}

/// Whether raw reads may touch the disk: never on one that sleeps or isn't the one its device
/// node was thought to be, nor on a spinning disk that smartctl didn't just
/// find awake (`-n standby` leaves a sleeping disk alone, and so must we).
pub(crate) fn may_read_raw(p: &Props) -> bool {
    use findex_proto::v1::property_value::Kind::Flag;
    let set = |key: &str| p.get(key) == Some(&Flag(true));
    !set("disk.asleep")
        && p.get_text("smart.unavailable") != Some(crate::smart::MISMATCH)
        && (!set("disk.rotational") || p.has("smart.power_on_hours"))
}

/// Reads the disk's first 8 KiB (MBR and, for 512- or 4096-byte sectors, the GPT header):
/// `disk.mbr_boot_code` and `disk.partition_table_guid`. Silent when the disk isn't readable.
pub(crate) fn disk_header(p: &mut Props, device: &str) {
    if !may_read_raw(p) {
        return;
    }
    let mut head = vec![0u8; 8192];
    #[cfg(unix)]
    let opened = crate::blockdev::open(device);
    #[cfg(windows)]
    let opened = fs::File::open(device).ok();
    let Some(mut f) = opened else {
        return;
    };
    if f.read_exact(&mut head).is_err() {
        return;
    }
    parse_header(p, &head);
}

/// The facts in a disk's first sectors.
pub(crate) fn parse_header(p: &mut Props, head: &[u8]) {
    if head.get(510..512) == Some(&[0x55, 0xaa]) {
        p.flag("disk.mbr_boot_code", head[..446].iter().any(|&b| b != 0));
    }
    for sector in [512usize, 4096] {
        if head.get(sector..sector + 8) == Some(b"EFI PART")
            && let Some(g) = guid_at(head, sector + 56)
        {
            p.text("disk.partition_table_guid", &g);
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use findex_proto::v1::property_value::Kind;

    use super::*;

    #[test]
    fn type_names_from_gpt_or_mbr() {
        let mut p = Props::default();
        p.text(
            "partition.type_guid",
            "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7",
        );
        type_name(&mut p);
        assert_eq!(
            p.get_text("partition.type_name"),
            Some("Microsoft basic data")
        );
        let mut p = Props::default();
        p.int("partition.mbr_type", 0x83);
        type_name(&mut p);
        assert_eq!(p.get_text("partition.type_name"), Some("Linux"));
        let mut p = Props::default();
        p.text(
            "partition.type_guid",
            "00000000-1111-2222-3333-444444444444",
        );
        type_name(&mut p);
        assert!(!p.has("partition.type_name"));
    }

    #[test]
    fn bootloaders_from_efi_folders() {
        let dirs = vec![
            ("BOOT".to_owned(), vec!["bootx64.efi".to_owned()]),
            ("Microsoft".to_owned(), vec![]),
            (
                "fedora".to_owned(),
                vec!["shimx64.efi".to_owned(), "grubx64.efi".to_owned()],
            ),
            ("systemd".to_owned(), vec!["systemd-bootx64.efi".to_owned()]),
            ("notes".to_owned(), vec!["readme.txt".to_owned()]),
        ];
        assert_eq!(
            bootloaders(&dirs),
            [
                "Fallback loader (\\EFI\\BOOT)",
                "Windows Boot Manager",
                "GRUB (fedora)",
                "systemd-boot"
            ]
        );
    }

    #[test]
    fn esp_scan_reads_a_mounted_folder() -> anyhow::Result<()> {
        let dir = std::env::temp_dir().join(format!("findex-esp-{}", std::process::id()));
        fs::create_dir_all(dir.join("EFI/Microsoft/Boot"))?;
        fs::write(dir.join("EFI/Microsoft/Boot/bootmgfw.efi"), b"")?;
        let mut p = Props::default();
        efi_bootloaders(&mut p, &dir);
        assert!(!p.has("partition.efi.bootloaders"), "not an ESP");
        p.int("partition.mbr_type", 0xef);
        efi_bootloaders(&mut p, &dir);
        fs::remove_dir_all(&dir)?;
        assert_eq!(
            p.get_text("partition.efi.bootloaders"),
            Some("Windows Boot Manager")
        );
        Ok(())
    }

    #[test]
    fn gpt_header_and_boot_code() {
        let mut head = vec![0u8; 8192];
        head[510] = 0x55;
        head[511] = 0xaa;
        head[512..520].copy_from_slice(b"EFI PART");
        let guid = [
            0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        head[568..584].copy_from_slice(&guid);
        let mut p = Props::default();
        parse_header(&mut p, &head);
        assert_eq!(p.get("disk.mbr_boot_code"), Some(&Kind::Flag(false)));
        assert_eq!(
            p.get_text("disk.partition_table_guid"),
            Some("00112233-4455-6677-8899-aabbccddeeff")
        );
        head[0] = 0xeb;
        head[512] = 0;
        let mut p = Props::default();
        parse_header(&mut p, &head);
        assert_eq!(p.get("disk.mbr_boot_code"), Some(&Kind::Flag(true)));
        assert!(!p.has("disk.partition_table_guid"));
    }
}
