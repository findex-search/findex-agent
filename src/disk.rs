//! Volume Properties of a Volume: capacity, partition, filesystem and the disk under it. Best
//! effort: what a platform or sandbox doesn't show is left out.
//!
//! - Linux and Android: `statvfs`, `/proc/self/mountinfo`, sysfs and the udev database, in
//!   `crate::sysfs`. An Android app sees capacity and filesystem; sysfs is mostly closed to it.
//! - Windows: the volume and storage IOCTLs in `crate::windisk`.
//! - Both: SMART through smartctl ([`crate::smart`]).

use std::path::Path;

use crate::props::Props;

/// The Volume Properties of the Volume `root` is on, plus its filesystem name.
pub(crate) fn info(root: &Path) -> (Props, String) {
    #[cfg(windows)]
    let (mut p, fs) = crate::windisk::info(root);
    #[cfg(unix)]
    let (mut p, fs) = crate::sysfs::info(root);
    crate::boot::type_name(&mut p);
    (p, fs)
}

/// `volume.display_name` for a Windows Index Root: `WinData (G:)` when the root is the whole
/// volume `G:\` and it has a label, else nothing (clients then show the root). `root` is the
/// Index Root as shown, `top` the volume's mount path (`G:\`).
#[cfg(any(windows, test))]
pub(crate) fn display_name(root: &str, top: &str, label: Option<&str>) -> Option<String> {
    let letter = top
        .strip_suffix('\\')
        .filter(|l| l.len() == 2 && l.ends_with(':') && l.as_bytes()[0].is_ascii_alphabetic())?;
    if !root.trim_end_matches('\\').eq_ignore_ascii_case(letter) {
        return None;
    }
    let label = label.map(str::trim).filter(|l| !l.is_empty())?;
    Some(format!("{label} ({})", letter.to_ascii_uppercase()))
}

#[cfg(unix)]
/// One line of `/proc/self/mountinfo` that matters here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Mount {
    pub(crate) major: u32,
    pub(crate) minor: u32,
    /// The mounted folder of the filesystem (a btrfs subvolume: `/@home`).
    pub(crate) root: String,
    pub(crate) target: String,
    /// Per-mount options (`rw,noatime`).
    pub(crate) options: String,
    pub(crate) fs: String,
    pub(crate) source: String,
    /// Filesystem options (`rw,compress=zstd:3,subvolid=257,subvol=/@home`).
    pub(crate) super_options: String,
}

#[cfg(unix)]
/// Parses mountinfo (`36 35 98:0 /mnt1 /mnt/parent rw - ext3 /dev/root rw`). Octal escapes in
/// paths (`\040` = space) are decoded.
pub(crate) fn parse_mountinfo(text: &str) -> Vec<Mount> {
    text.lines()
        .filter_map(|line| {
            let (left, right) = line.split_once(" - ")?;
            let l: Vec<&str> = left.split(' ').collect();
            let r: Vec<&str> = right.split(' ').collect();
            let (major, minor) = l.get(2)?.split_once(':')?;
            Some(Mount {
                major: major.parse().ok()?,
                minor: minor.parse().ok()?,
                root: unescape(l.get(3)?),
                target: unescape(l.get(4)?),
                options: (*l.get(5)?).to_owned(),
                fs: (*r.first()?).to_owned(),
                source: unescape(r.get(1).copied().unwrap_or_default()),
                super_options: r.get(2).copied().unwrap_or_default().to_owned(),
            })
        })
        .collect()
}

#[cfg(unix)]
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && let Ok(v) = u8::from_str_radix(&s[i + 1..i + 4], 8)
        {
            out.push(v);
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(unix)]
/// Bus and port from a sysfs device path such as
/// `/sys/devices/pci0000:00/0000:00:14.0/usb2/2-1/2-1.4/2-1.4:1.0/host6/.../block/sdb`.
pub(crate) fn bus_and_port(sys_path: &str) -> (&'static str, String) {
    let parts: Vec<&str> = sys_path.split('/').collect();
    let last = |pred: &dyn Fn(&str) -> bool| {
        parts
            .iter()
            .rev()
            .find(|p| pred(p))
            .map(|p| (*p).to_owned())
    };
    if sys_path.contains("/usb") {
        // The deepest `N-a.b` segment names the physical port (`2-1.4` = bus 2, port 1, hub port 4).
        let port = last(&|p: &str| {
            p.contains('-')
                && !p.contains(':')
                && p.chars().next().is_some_and(|c| c.is_ascii_digit())
        });
        return ("usb", port.map(|p| format!("usb{p}")).unwrap_or_default());
    }
    if sys_path.contains("/nvme") {
        // The controller (`nvme0`), not the namespace (`nvme0n1`).
        let port = last(&|p: &str| {
            p.strip_prefix("nvme")
                .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
        });
        return ("nvme", port.unwrap_or_default());
    }
    if let Some(port) =
        last(&|p: &str| p.starts_with("ata") && p[3..].chars().all(|c| c.is_ascii_digit()))
    {
        return ("sata", port);
    }
    if sys_path.contains("/mmc") {
        return (
            "sd",
            last(&|p: &str| p.starts_with("mmc")).unwrap_or_default(),
        );
    }
    if sys_path.contains("/virtio") || sys_path.contains("/xen") {
        return ("virtual", String::new());
    }
    if sys_path.contains("/ufs") {
        return ("ufs", String::new());
    }
    if sys_path.contains("/host") && sys_path.contains("/target") {
        return ("scsi", String::new());
    }
    ("", String::new())
}

/// The physical disk under an Unraid array device (`md1p1` → `sde`), from `/proc/mdstat`'s
/// `diskName.N=md1p1` and `rdevName.N=sde` lines.
#[cfg(unix)]
pub(crate) fn unraid_member(device: &str, mdstat: &str) -> Option<String> {
    let slot = mdstat.lines().find_map(|l| {
        let (k, v) = l.split_once('=')?;
        (v == device).then(|| k.strip_prefix("diskName."))?
    })?;
    mdstat
        .lines()
        .find_map(|l| l.strip_prefix(&format!("rdevName.{slot}=")))
        .filter(|m| !m.is_empty())
        .map(str::to_owned)
}

/// The array slot (`parity`, `disk1`, `parity2`) and id (`<model>_<serial>`) Unraid's driver has
/// for the disk the kernel calls `name`.
#[cfg(unix)]
pub(crate) fn unraid_id(name: &str, mdstat: &str) -> Option<(String, String)> {
    let get = |key: String| mdstat.lines().find_map(|l| l.strip_prefix(&key));
    let slot = mdstat.lines().find_map(|l| {
        let (k, v) = l.split_once('=')?;
        (v == name).then(|| k.strip_prefix("rdevName."))?
    })?;
    let id = get(format!("rdevId.{slot}=")).filter(|id| !id.is_empty())?;
    let shown = match slot {
        "0" => "parity".to_owned(),
        "29" => "parity2".to_owned(),
        n => format!("disk{n}"),
    };
    Some((shown, id.to_owned()))
}

/// Every physical disk of this Device the platform shows, with the Volumes of `roots` on it.
/// Empty where the Agent can't list disks (an Android app).
pub(crate) fn all(roots: &[(std::path::PathBuf, u64)]) -> Vec<findex_proto::v1::Disk> {
    #[cfg(windows)]
    return crate::windisk::disks(roots);
    #[cfg(unix)]
    return crate::sysfs::disks(roots);
}

// The parsers and `info` on a real folder are Unix-only; Windows has no tests here yet.
#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn display_name_is_label_and_letter_for_whole_volumes() {
        assert_eq!(
            display_name(r"G:\", r"G:\", Some("WinData")).as_deref(),
            Some("WinData (G:)")
        );
        assert_eq!(
            display_name("g:", r"G:\", Some(" Games ")).as_deref(),
            Some("Games (G:)")
        );
        assert_eq!(display_name(r"G:\", r"G:\", None), None);
        assert_eq!(display_name(r"G:\", r"G:\", Some("")), None);
        assert_eq!(display_name(r"G:\Users", r"G:\", Some("WinData")), None);
        assert_eq!(display_name(r"C:\mnt\x\", r"C:\mnt\x\", Some("Data")), None);
    }

    #[cfg(unix)]
    #[test]
    fn mountinfo_lines() {
        let m = parse_mountinfo(
            "36 35 98:0 /mnt1 /mnt/my\\040disk rw,noatime master:1 - ext4 /dev/sdb1 rw\n\
             40 1 0:45 / /storage/emulated rw - fuse /dev/fuse rw\nbroken line\n",
        );
        assert_eq!(m.len(), 2);
        assert_eq!(m[0].target, "/mnt/my disk");
        assert_eq!(
            (m[0].root.as_str(), m[0].options.as_str()),
            ("/mnt1", "rw,noatime")
        );
        assert_eq!(m[0].super_options, "rw");
        assert_eq!((m[0].major, m[0].minor, m[0].fs.as_str()), (98, 0, "ext4"));
        assert_eq!(m[1].source, "/dev/fuse");
    }

    #[cfg(unix)]
    #[test]
    fn bus_from_sysfs_paths() {
        assert_eq!(
            bus_and_port(
                "/sys/devices/pci0000:00/0000:00:14.0/usb2/2-1/2-1.4/2-1.4:1.0/host6/target6:0:0/6:0:0:0/block/sdb"
            ),
            ("usb", "usb2-1.4".to_owned())
        );
        assert_eq!(
            bus_and_port(
                "/sys/devices/pci0000:00/0000:00:17.0/ata3/host2/target2:0:0/2:0:0:0/block/sda"
            ),
            ("sata", "ata3".to_owned())
        );
        assert_eq!(
            bus_and_port("/sys/devices/pci0000:00/0000:00:1d.0/0000:3d:00.0/nvme/nvme0/nvme0n1"),
            ("nvme", "nvme0".to_owned())
        );
        assert_eq!(
            bus_and_port("/sys/devices/platform/soc/mmc1/mmc1:aaaa/block/mmcblk1").0,
            "sd"
        );
        assert_eq!(bus_and_port("/sys/devices/virtual/block/loop0").0, "");
    }

    #[cfg(unix)]
    #[test]
    fn info_of_temp_dir_has_capacity() {
        let (p, _) = info(&std::env::temp_dir());
        let total = p.get_int("partition.total_bytes").unwrap_or(0);
        let free = p.get_int("partition.free_bytes").unwrap_or(i64::MAX);
        assert!(total > 0 && free <= total, "{p:?}");
    }

    #[test]
    fn unraid_array_disk_maps_to_its_member() {
        let mdstat = "diskName.0=\nrdevName.0=sdm\ndiskName.1=md1p1\nrdevName.1=sde\ndiskName.2=md2p1\nrdevName.2=\n";
        assert_eq!(unraid_member("md1p1", mdstat).as_deref(), Some("sde"));
        assert_eq!(unraid_member("md2p1", mdstat), None, "missing disk");
        assert_eq!(unraid_member("sda", mdstat), None);
        let mdstat = "rdevName.0=sdh\nrdevId.0=ST8000_X\nrdevName.1=sdf\nrdevId.1=WDC_Y\nrdevName.2=\nrdevId.2=\nrdevName.29=sdg\nrdevId.29=ST8000_Z\n";
        let id = |n| unraid_id(n, mdstat);
        assert_eq!(id("sdh"), Some(("parity".into(), "ST8000_X".into())));
        assert_eq!(id("sdf"), Some(("disk1".into(), "WDC_Y".into())));
        assert_eq!(id("sdg"), Some(("parity2".into(), "ST8000_Z".into())));
        assert_eq!(id("sda"), None);
    }
}
