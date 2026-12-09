//! Disk details of a Volume for Settings → Sources: capacity, free space, filesystem, label and
//! the hardware under it (model, serial, bus, USB speed, port, rotational). Best effort: what a
//! platform or sandbox doesn't show stays empty.
//!
//! - Linux and Android: `statvfs`, `/proc/self/mountinfo`, sysfs (`/sys/dev/block/M:m`) and
//!   `/dev/disk/by-label`. An Android app sees capacity and filesystem; sysfs is mostly closed to it.
//! - Windows: the storage IOCTLs in [`crate::ntfs`].

use std::path::Path;

use findex_proto::v1::DiskInfo;

/// What the Agent can find out about the Volume `root` is on, plus its filesystem name.
pub(crate) fn info(root: &Path) -> (DiskInfo, String) {
    #[cfg(windows)]
    {
        crate::ntfs::disk_info(root)
    }
    #[cfg(unix)]
    {
        unix::info(root)
    }
}

#[cfg(unix)]
/// One line of `/proc/self/mountinfo` that matters here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Mount {
    pub(crate) major: u32,
    pub(crate) minor: u32,
    pub(crate) target: String,
    pub(crate) fs: String,
    pub(crate) source: String,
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
                target: unescape(l.get(4)?),
                fs: (*r.first()?).to_owned(),
                source: unescape(r.get(1).copied().unwrap_or_default()),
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

#[cfg(unix)]
mod unix {
    use std::fs;
    use std::os::unix::fs::MetadataExt as _;
    use std::path::{Path, PathBuf};

    use findex_proto::v1::DiskInfo;

    use super::{Mount, bus_and_port, parse_mountinfo};

    fn read(p: impl AsRef<Path>) -> String {
        fs::read_to_string(p)
            .map(|s| s.trim().to_owned())
            .unwrap_or_default()
    }

    pub(super) fn info(root: &Path) -> (DiskInfo, String) {
        let mut d = DiskInfo::default();
        if let Ok(st) = rustix::fs::statvfs(root) {
            d.total_bytes = st.f_blocks.saturating_mul(st.f_frsize);
            d.free_bytes = st.f_bavail.saturating_mul(st.f_frsize);
        }
        let Ok(meta) = fs::metadata(root) else {
            return (d, String::new());
        };
        let dev = meta.dev();
        let (major, minor) = (rustix::fs::major(dev), rustix::fs::minor(dev));
        let mounts = parse_mountinfo(&read("/proc/self/mountinfo"));
        // The mount whose device matches, deepest mount point first (bind mounts repeat devices).
        // btrfs gives files an anonymous device number that mountinfo doesn't list; then the
        // deepest mount containing `root` is the one.
        let containing = |exact: bool| {
            mounts
                .iter()
                .filter(|m| !exact || (m.major == major && m.minor == minor))
                .filter(|m| root.starts_with(&m.target))
                .max_by_key(|m| m.target.len())
        };
        let mount: Option<&Mount> = containing(true).or_else(|| containing(false));
        let fs_name = mount.map(|m| m.fs.clone()).unwrap_or_default();
        if let Some(m) = mount
            && m.source.starts_with("/dev/")
        {
            d.device.clone_from(&m.source);
            d.label = label_of(&m.source);
        }
        // The disk behind it: through the block device's numbers, or (btrfs) the mount's source.
        let (hw_major, hw_minor) = mount
            .filter(|m| m.major != major || m.minor != minor || m.major == 0)
            .and_then(|m| source_numbers(&m.source))
            .unwrap_or((major, minor));
        hardware(&mut d, hw_major, hw_minor);
        (d, fs_name)
    }

    /// Major and minor of a block device node such as `/dev/sdj1`, from sysfs.
    fn source_numbers(source: &str) -> Option<(u32, u32)> {
        let name = source.strip_prefix("/dev/")?;
        let dev = read(format!("/sys/class/block/{name}/dev"));
        let (a, b) = dev.split_once(':')?;
        Some((a.parse().ok()?, b.parse().ok()?))
    }

    /// The label whose `/dev/disk/by-label` link points at `device`.
    fn label_of(device: &str) -> String {
        let Ok(dir) = fs::read_dir("/dev/disk/by-label") else {
            return String::new();
        };
        let want = fs::canonicalize(device).unwrap_or_else(|_| PathBuf::from(device));
        dir.flatten()
            .find(|e| fs::canonicalize(e.path()).is_ok_and(|t| t == want))
            .map(|e| decode_hex_escapes(&e.file_name().to_string_lossy()))
            .unwrap_or_default()
    }

    /// udev writes special characters in labels as `\x20`.
    fn decode_hex_escapes(s: &str) -> String {
        let mut out = String::new();
        let mut rest = s;
        while let Some(i) = rest.find("\\x") {
            out.push_str(&rest[..i]);
            if let Some(b) = rest
                .get(i + 2..i + 4)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
            {
                out.push(char::from(b));
                rest = &rest[i + 4..];
            } else {
                out.push_str("\\x");
                rest = &rest[i + 2..];
            }
        }
        out.push_str(rest);
        out
    }

    /// Model, serial, bus, port, USB speed and rotational from sysfs.
    fn hardware(d: &mut DiskInfo, major: u32, minor: u32) {
        let Ok(mut dev) = fs::canonicalize(format!("/sys/dev/block/{major}:{minor}")) else {
            return;
        };
        // A partition's disk is its parent directory.
        if dev.join("partition").exists()
            && let Some(parent) = dev.parent()
        {
            dev = parent.to_path_buf();
        }
        // An Unraid array disk (`md1p1`) is a virtual device over one physical disk.
        if let Some(name) = dev.file_name().map(|n| n.to_string_lossy().into_owned())
            && let Some(member) = super::unraid_member(&name, &read("/proc/mdstat"))
        {
            dev = PathBuf::from(format!("/sys/block/{member}"));
        }
        let device = dev.join("device");
        d.model = read(device.join("model"));
        if d.model.is_empty() {
            d.model = read(device.join("name")); // SD/eMMC
        }
        d.serial = [
            device.join("serial"),
            dev.join("serial"),
            device.join("wwid"),
        ]
        .iter()
        .map(read)
        .find(|s| !s.is_empty())
        .unwrap_or_default();
        d.removable = read(dev.join("removable")) == "1";
        d.rotational = match read(dev.join("queue/rotational")).as_str() {
            "1" => Some(true),
            "0" => Some(false),
            _ => None,
        };
        let sys_path = dev.to_string_lossy().into_owned();
        let (bus, port) = bus_and_port(&sys_path);
        d.bus = match (bus, read(device.join("type")).as_str()) {
            ("sd", "MMC") => "emmc".into(),
            (b, _) => b.into(),
        };
        d.port = port;
        if bus == "usb" {
            // The USB device directory (with `speed`) is an ancestor of the block device.
            d.usb_speed_mbps = dev
                .ancestors()
                .map(|a| read(a.join("speed")))
                .find(|s| !s.is_empty())
                .and_then(|s| s.parse::<f64>().ok())
                .map_or(0, |mbps| {
                    #[allow(
                        clippy::cast_possible_truncation,
                        clippy::cast_sign_loss,
                        reason = "USB speeds fit in u32"
                    )]
                    let v = mbps as u32;
                    v
                });
        }
        if let Some(name) = dev.file_name() {
            let disk = format!("/dev/{}", name.to_string_lossy());
            if d.device.is_empty() {
                d.device.clone_from(&disk);
            }
            crate::smart::fill(d, &disk);
        }
    }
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

// The parsers and `info` on a real folder are Unix-only; Windows has no tests here yet.
#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn mountinfo_lines() {
        let m = parse_mountinfo(
            "36 35 98:0 /mnt1 /mnt/my\\040disk rw,noatime master:1 - ext4 /dev/sdb1 rw\n\
             40 1 0:45 / /storage/emulated rw - fuse /dev/fuse rw\nbroken line\n",
        );
        assert_eq!(m.len(), 2);
        assert_eq!(m[0].target, "/mnt/my disk");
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
        let (d, _) = info(&std::env::temp_dir());
        assert!(d.total_bytes > 0 && d.free_bytes <= d.total_bytes, "{d:?}");
    }

    #[test]
    fn unraid_array_disk_maps_to_its_member() {
        let mdstat = "diskName.0=\nrdevName.0=sdm\ndiskName.1=md1p1\nrdevName.1=sde\ndiskName.2=md2p1\nrdevName.2=\n";
        assert_eq!(unraid_member("md1p1", mdstat).as_deref(), Some("sde"));
        assert_eq!(unraid_member("md2p1", mdstat), None, "missing disk");
        assert_eq!(unraid_member("sda", mdstat), None);
    }
}
