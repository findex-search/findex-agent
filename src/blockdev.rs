//! Which device node is which disk. Kernel names (`sdb`) are handed out at boot and move when a
//! disk is added or replaced, and a container may map a disk to a node of any name. So a name
//! never picks the node: sysfs gives the kernel's device number for the name, and only a node
//! with that number is opened. What smartctl then says is checked against the serial number or
//! World Wide Name the kernel itself read from the disk.

use std::fs;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};

use serde_json::Value;

/// Device number of a block device: major, minor.
pub(crate) type Numbers = (u32, u32);

fn split(rdev: u64) -> Numbers {
    (rustix::fs::major(rdev), rustix::fs::minor(rdev))
}

fn read(p: impl AsRef<Path>) -> String {
    fs::read_to_string(p)
        .map(|s| s.trim().to_owned())
        .unwrap_or_default()
}

/// The kernel's device number for a block device given as `/dev/sdj1` or `/dev/mapper/x`. The
/// name counts as the kernel's own; only a name sysfs doesn't know is followed as a link.
pub(crate) fn numbers(source: &str) -> Option<Numbers> {
    let of = |path: &Path| {
        let name = path.file_name()?.to_string_lossy().into_owned();
        let dev = read(format!("/sys/class/block/{name}/dev"));
        let (a, b) = dev.split_once(':')?;
        Some((a.parse().ok()?, b.parse().ok()?))
    };
    source.strip_prefix("/dev/")?;
    of(Path::new(source)).or_else(|| of(&fs::canonicalize(source).ok()?))
}

/// The node with device number `want`, whatever it is called.
fn matching(nodes: impl IntoIterator<Item = (PathBuf, Numbers)>, want: Numbers) -> Option<PathBuf> {
    nodes.into_iter().find(|(_, n)| *n == want).map(|(p, _)| p)
}

/// The device node here of the block device the kernel calls `source` (`/dev/sdb`); `None` when
/// there is none, such as a disk not passed into the container.
pub(crate) fn node(source: &str) -> Option<PathBuf> {
    let nodes = fs::read_dir("/dev").ok()?.flatten().filter_map(|e| {
        let meta = e.metadata().ok()?;
        meta.file_type()
            .is_block_device()
            .then(|| (e.path(), split(meta.rdev())))
    });
    matching(nodes, numbers(source)?)
}

/// Opens the block device the kernel calls `source`, read-only, and checks that the opened file
/// is that device.
pub(crate) fn open(source: &str) -> Option<fs::File> {
    let f = fs::File::open(node(source)?).ok()?;
    let opened = split(f.metadata().ok()?.rdev());
    (Some(opened) == numbers(source)).then_some(f)
}

/// What the kernel read from the disk itself: serial number and World Wide Name (either may be
/// empty).
#[derive(Debug, Default, Clone, PartialEq)]
pub(crate) struct Identity {
    pub(crate) serial: String,
    pub(crate) wwid: String,
}

impl Identity {
    /// Of the disk at `dir` (`/sys/block/sdb`).
    pub(crate) fn of(dir: &Path) -> Self {
        let device = dir.join("device");
        let serial = [device.join("serial"), dir.join("serial")]
            .iter()
            .map(read)
            .find(|s| !s.is_empty())
            .or_else(|| {
                // SCSI and SATA: the Unit Serial Number page, after its 4-byte header.
                let page = fs::read(device.join("vpd_pg80")).ok()?;
                Some(String::from_utf8_lossy(page.get(4..)?).into_owned())
            })
            .unwrap_or_default();
        let wwid = [device.join("wwid"), dir.join("wwid")]
            .iter()
            .map(read)
            .find(|s| !s.is_empty())
            .unwrap_or_default();
        Self {
            serial: serial.trim_matches(['\0', ' ']).to_owned(),
            wwid,
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.serial.is_empty() && self.wwid.is_empty()
    }

    /// Whether smartctl's report `v` is about this disk: the serial numbers decide; without one
    /// the World Wide Names do. Nothing to compare is no match.
    pub(crate) fn matches(&self, v: &Value) -> bool {
        if let Some(serial) = v["serial_number"].as_str()
            && !self.serial.is_empty()
        {
            return serial.trim().eq_ignore_ascii_case(&self.serial);
        }
        let wwn = &v["wwn"];
        let (Some(naa), Some(oui), Some(id)) =
            (wwn["naa"].as_u64(), wwn["oui"].as_u64(), wwn["id"].as_u64())
        else {
            return false;
        };
        self.wwid
            .eq_ignore_ascii_case(&format!("naa.{naa:x}{oui:06x}{id:09x}"))
    }

    /// Whether Unraid's name for a disk (`<model>_<serial>`) is this disk's.
    pub(crate) fn is_unraid_id(&self, id: &str) -> bool {
        !self.serial.is_empty() && id.ends_with(&self.serial.replace(' ', "_"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A container created when disk A was `sdb` and disk B `sdc`; after a reboot the kernel
    /// calls A `sdc` (8:32) and B `sdd` (8:48), while the nodes keep their old names.
    #[test]
    fn moved_drive_letters_still_find_the_right_disk() {
        let nodes = || {
            [
                (PathBuf::from("/dev/sdb"), (8, 32)),
                (PathBuf::from("/dev/sdc"), (8, 48)),
            ]
        };
        // The kernel's sdc (8:32) is behind the node called sdb, not the one called sdc.
        assert_eq!(matching(nodes(), (8, 32)), Some("/dev/sdb".into()));
        assert_eq!(matching(nodes(), (8, 48)), Some("/dev/sdc".into()));
        // The kernel's sdb (8:16) isn't passed in: nothing, although a node has that name.
        assert_eq!(matching(nodes(), (8, 16)), None);
    }

    #[test]
    fn another_disks_report_is_refused() {
        let disk = Identity {
            serial: "W8E0HBXQ".into(),
            wwid: "naa.5000c5009d6c81a4".into(),
        };
        let wwn = json!({ "naa": 5, "oui": 0xc50, "id": 0x0_9d6c_81a4_u64 });
        assert!(disk.matches(&json!({ "serial_number": "W8E0HBXQ" })));
        assert!(!disk.matches(&json!({ "serial_number": "27KWUMRAS", "wwn": wwn })));
        assert!(
            !disk.matches(&json!({ "smart_status": { "passed": true } })),
            "a report that names no disk proves nothing"
        );
        let by_wwn = Identity {
            serial: String::new(),
            ..disk.clone()
        };
        assert!(by_wwn.matches(&json!({ "serial_number": "W8E0HBXQ", "wwn": wwn })));
        assert!(!Identity::default().matches(&json!({ "serial_number": "W8E0HBXQ" })));
        assert!(disk.is_unraid_id("ST2000DM001-1ER164_W8E0HBXQ"));
        assert!(!disk.is_unraid_id("TOSHIBA_DT01ACA200_27KWUMRAS"));
    }
}
