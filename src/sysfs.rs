//! Volume Properties on Linux and Android from files the kernel and udev publish: `statvfs`,
//! `/proc/self/mountinfo`, sysfs (`/sys/dev/block`, `/sys/fs/btrfs`, `/sys/fs/ext4`) and the udev
//! database (`/run/udev/data`). No ioctls: btrfs profiles, checksum and device error counters are
//! in sysfs too. Whatever isn't readable (an Android app sandbox, a container) is left out.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use findex_proto::v1::Disk;

use crate::blockdev::Identity;
use crate::disk::{Mount, bus_and_port, parse_mountinfo, unraid_id, unraid_member};
use crate::props::Props;

fn read(p: impl AsRef<Path>) -> String {
    fs::read_to_string(p)
        .map(|s| s.trim().to_owned())
        .unwrap_or_default()
}

fn read_u64(p: impl AsRef<Path>) -> Option<u64> {
    read(p).parse().ok()
}

pub(crate) fn info(root: &Path) -> (Props, String) {
    let mut p = Props::default();
    statvfs(&mut p, root);
    let Some((mount, (hw_major, hw_minor))) = locate(root) else {
        return (p, String::new());
    };
    let mount = mount.as_ref();
    let fs_name = mount.map(|m| m.fs.clone()).unwrap_or_default();
    if let Some(m) = mount {
        p.text("fs.mount_options", &m.options);
        p.text("fs.options", &m.super_options);
    }
    if let Some(m) = mount.filter(|m| m.source.starts_with("/dev/")) {
        p.text("partition.device", &m.source);
    }
    udev(&mut p, hw_major, hw_minor);
    partition(&mut p, hw_major, hw_minor);
    if let Some(m) = mount {
        match m.fs.as_str() {
            "btrfs" => btrfs(&mut p, m),
            "ext4" | "ext3" | "ext2" => ext4(&mut p, m),
            _ => {}
        }
    }
    hardware(&mut p, hw_major, hw_minor);
    if let Some(m) = mount {
        superblocks(&mut p, m);
        crate::boot::efi_bootloaders(&mut p, Path::new(&m.target));
    }
    if let Some(disk) = p.get_text("disk.device").map(str::to_owned) {
        crate::boot::disk_header(&mut p, &disk);
    }
    (p, fs_name)
}

/// The mount `root` is on and the device number of the block device behind it.
fn locate(root: &Path) -> Option<(Option<Mount>, (u32, u32))> {
    let dev = fs::metadata(root).ok()?.dev();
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
    let mount = containing(true).or_else(|| containing(false)).cloned();
    // The block device behind it: its own numbers, or (btrfs) the mount's source.
    let numbers = mount
        .as_ref()
        .filter(|m| m.major != major || m.minor != minor || m.major == 0)
        .and_then(|m| crate::blockdev::numbers(&m.source))
        .unwrap_or((major, minor));
    Some((mount, numbers))
}

/// What only the on-disk superblocks hold (ext4 state, times and features; btrfs member
/// devices), read-only from the devices, plus the btrfs feature list from sysfs.
fn superblocks(p: &mut Props, m: &Mount) {
    use crate::extsb;
    let raw = crate::boot::may_read_raw(p);
    match m.fs.as_str() {
        "ext4" | "ext3" | "ext2" if raw => {
            if let Some(sb) = extsb::read_fs(p, &m.source, extsb::EXT_OFFSET, extsb::EXT_LEN) {
                extsb::ext4(p, &sb);
            }
        }
        "btrfs" => {
            let Some(dir) = btrfs_dir(&m.source) else {
                return;
            };
            if !p.has("partition.label") {
                p.text("partition.label", &read(dir.join("label")));
            }
            if !p.has("fs.uuid")
                && let Some(fsid) = dir.file_name()
            {
                p.text("fs.uuid", &fsid.to_string_lossy());
            }
            let names: Vec<String> = fs::read_dir(dir.join("features"))
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            p.text("fs.btrfs.features", &extsb::btrfs_features(&names));
            let devices: Vec<String> = fs::read_dir(dir.join("devices"))
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| format!("/dev/{}", e.file_name().to_string_lossy()))
                .collect();
            for dev in devices.into_iter().filter(|_| raw) {
                let sb =
                    extsb::read_at(&dev, extsb::BTRFS_OFFSET, extsb::BTRFS_LEN).or_else(|| {
                        // The mounted device itself may be readable only through the whole disk.
                        // Two paths that both fail to resolve (in a container) aren't the same.
                        let same = dev == m.source
                            || matches!(
                                (fs::canonicalize(&dev), fs::canonicalize(&m.source)),
                                (Ok(a), Ok(b)) if a == b
                            );
                        same.then(|| {
                            extsb::read_fs(p, &m.source, extsb::BTRFS_OFFSET, extsb::BTRFS_LEN)
                        })?
                    });
                if let Some(sb) = sb
                    && let Some(id) = extsb::btrfs_device(p, &sb)
                {
                    p.text(&format!("fs.btrfs.device.{id}.name"), &dev);
                }
            }
        }
        _ => {}
    }
}

/// Capacity, inodes and limits of the filesystem.
fn statvfs(p: &mut Props, root: &Path) {
    let Ok(st) = rustix::fs::statvfs(root) else {
        return;
    };
    p.uint(
        "partition.total_bytes",
        st.f_blocks.saturating_mul(st.f_frsize),
    );
    p.uint(
        "partition.free_bytes",
        st.f_bavail.saturating_mul(st.f_frsize),
    );
    p.uint("fs.block_bytes", st.f_frsize);
    if st.f_files > 0 {
        p.uint("fs.inodes_count", st.f_files);
        p.uint("fs.inodes_free_count", st.f_ffree);
    }
    p.uint("fs.max_name_length", st.f_namemax);
    p.flag(
        "fs.read_only",
        st.f_flag.contains(rustix::fs::StatVfsMountFlags::RDONLY),
    );
}

/// The `E:KEY=value` lines of udev's database entry for a block device.
fn udev_env(major: u32, minor: u32) -> BTreeMap<String, String> {
    read(format!("/run/udev/data/b{major}:{minor}"))
        .lines()
        .filter_map(|l| l.strip_prefix("E:")?.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}

/// Label, UUIDs and partition table entry as udev's blkid probe saw them.
fn udev(p: &mut Props, major: u32, minor: u32) {
    let env = udev_env(major, minor);
    let get = |k: &str| env.get(k).map(String::as_str).unwrap_or_default();
    p.text(
        "partition.label",
        &decode_hex_escapes(get("ID_FS_LABEL_ENC")),
    );
    if !p.has("partition.label") {
        p.text("partition.label", get("ID_FS_LABEL"));
    }
    p.text("fs.uuid", get("ID_FS_UUID"));
    p.text("fs.version", get("ID_FS_VERSION"));
    p.text(
        "partition.style",
        match get("ID_PART_ENTRY_SCHEME") {
            "dos" => "mbr",
            other => other,
        },
    );
    p.text("partition.guid", get("ID_PART_ENTRY_UUID"));
    if get("ID_PART_TABLE_TYPE") == "gpt" {
        p.text("disk.partition_table_guid", get("ID_PART_TABLE_UUID"));
    }
    p.text(
        "partition.name",
        &decode_hex_escapes(get("ID_PART_ENTRY_NAME")),
    );
    let ty = get("ID_PART_ENTRY_TYPE");
    if let Some(hex) = ty.strip_prefix("0x") {
        if let Ok(t) = i64::from_str_radix(hex, 16) {
            p.int("partition.mbr_type", t);
        }
    } else {
        p.text("partition.type_guid", ty);
    }
    if let Some(flags) = get("ID_PART_ENTRY_FLAGS")
        .strip_prefix("0x")
        .and_then(|h| u64::from_str_radix(h, 16).ok())
    {
        if get("ID_PART_ENTRY_SCHEME") == "dos" {
            p.flag("partition.bootable", flags & 0x80 != 0);
        } else {
            p.uint("partition.gpt_attributes", flags);
        }
    }
}

/// Number, offset and size of the partition, from sysfs (sizes there are 512-byte units).
fn partition(p: &mut Props, major: u32, minor: u32) {
    let dir = PathBuf::from(format!("/sys/dev/block/{major}:{minor}"));
    let Some(number) = read_u64(dir.join("partition")) else {
        return;
    };
    p.uint("partition.number", number);
    if let Some(start) = read_u64(dir.join("start")) {
        p.uint("partition.offset_bytes", start.saturating_mul(512));
    }
    if let Some(size) = read_u64(dir.join("size")) {
        p.uint("partition.size_bytes", size.saturating_mul(512));
    }
}

/// btrfs: subvolume and compression from the mount, profiles, checksum and per-device error
/// counters from `/sys/fs/btrfs/<fsid>`.
fn btrfs(p: &mut Props, m: &Mount) {
    p.text("fs.btrfs.subvolume", &m.root);
    for opt in m.super_options.split(',') {
        match opt.split_once('=') {
            Some(("subvolid", id)) => {
                if let Ok(id) = id.parse::<u64>() {
                    p.uint("fs.btrfs.subvolume_id", id);
                }
            }
            Some(("compress" | "compress-force", c)) => p.text("fs.btrfs.compression", c),
            _ => {}
        }
    }
    let Some(dir) = btrfs_dir(&m.source) else {
        return;
    };
    p.text(
        "fs.btrfs.csum_type",
        read(dir.join("checksum"))
            .split(' ')
            .next()
            .unwrap_or_default(),
    );
    for (key, file) in [
        ("fs.btrfs.node_bytes", "nodesize"),
        ("fs.btrfs.sector_bytes", "sectorsize"),
        ("fs.btrfs.generation", "generation"),
    ] {
        if let Some(n) = read_u64(dir.join(file)) {
            p.uint(key, n);
        }
    }
    for kind in ["data", "metadata", "system"] {
        let alloc = dir.join("allocation").join(kind);
        let profiles: Vec<String> = fs::read_dir(&alloc)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.path().join("total_bytes").exists())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        if let [profile] = profiles.as_slice() {
            p.text(&format!("fs.btrfs.{kind}_profile"), profile);
        } else if !profiles.is_empty() {
            // Mid-conversion (balance): more than one profile at once.
            p.text(&format!("fs.btrfs.{kind}_profile"), &profiles.join(","));
        }
        if let Some(n) = read_u64(alloc.join("bytes_used")) {
            p.uint(&format!("fs.btrfs.{kind}_used_bytes"), n);
        }
        if let Some(n) = read_u64(alloc.join("total_bytes")) {
            p.uint(&format!("fs.btrfs.{kind}_allocated_bytes"), n);
        }
    }
    let devices: Vec<_> = fs::read_dir(dir.join("devinfo"))
        .into_iter()
        .flatten()
        .flatten()
        .collect();
    p.uint("fs.btrfs.devices_count", devices.len() as u64);
    #[cfg(target_os = "linux")]
    let top = fs::File::open(&m.target).ok();
    for d in devices {
        let id = d.file_name().to_string_lossy().into_owned();
        #[cfg(target_os = "linux")]
        if let Some(top) = &top {
            btrfs_dev_info(p, top, &id);
        }
        for line in read(d.path().join("error_stats")).lines() {
            if let Some((name, n)) = line.split_once(' ')
                && let Ok(n) = n.trim().parse::<u64>()
            {
                // `write_errs` → `fs.btrfs.device.1.write_errors_count`.
                let name = name.replace("_errs", "_errors");
                p.uint(&format!("fs.btrfs.device.{id}.{name}_count"), n);
            }
        }
    }
}

/// Size, use, UUID and block device of btrfs member `id` from `BTRFS_IOC_DEV_INFO`, for members
/// whose superblock couldn't be read (no raw access, or a member not passed into a container).
#[cfg(target_os = "linux")]
fn btrfs_dev_info(p: &mut Props, top: &fs::File, id: &str) {
    use std::os::fd::AsFd as _;
    let key = |k: &str| format!("fs.btrfs.device.{id}.{k}");
    if p.has(&key("size_bytes")) && p.has(&key("name")) {
        return;
    }
    let Some(info) = id
        .parse()
        .ok()
        .and_then(|devid| crate::linsys::btrfs_dev_info(top.as_fd(), devid).ok())
    else {
        return;
    };
    if !p.has(&key("size_bytes")) {
        p.uint(&key("size_bytes"), info.total_bytes);
        p.uint(&key("used_bytes"), info.bytes_used);
    }
    if !p.has(&key("uuid"))
        && let Some(u) = crate::extsb::guid_at_be(&info.uuid, 0)
    {
        p.text(&key("uuid"), &u);
    }
    if !p.has(&key("name")) && !info.path.is_empty() {
        p.text(&key("name"), &info.path);
    }
}

/// `/sys/fs/btrfs/<fsid>` of the filesystem on the block device `source`.
fn btrfs_dir(source: &str) -> Option<PathBuf> {
    let name = Path::new(source)
        .file_name()?
        .to_string_lossy()
        .into_owned();
    let canonical = fs::canonicalize(source)
        .ok()
        .and_then(|c| c.file_name().map(|n| n.to_string_lossy().into_owned()));
    fs::read_dir("/sys/fs/btrfs")
        .ok()?
        .flatten()
        .map(|e| e.path())
        .find(|fsid| {
            let devices = fsid.join("devices");
            devices.join(&name).exists()
                || canonical.as_ref().is_some_and(|c| devices.join(c).exists())
        })
}

/// ext2/3/4: error counters and lifetime writes from `/sys/fs/ext4/<device>`.
fn ext4(p: &mut Props, m: &Mount) {
    let Some(name) = Path::new(&m.source).file_name() else {
        return;
    };
    let dir = Path::new("/sys/fs/ext4").join(name);
    if let Some(kb) = read_u64(dir.join("lifetime_write_kbytes")) {
        p.uint("fs.ext4.lifetime_written_bytes", kb.saturating_mul(1024));
    }
    if let Some(n) = read_u64(dir.join("errors_count")) {
        p.uint("fs.ext4.errors_count", n);
    }
    for (file, key) in [
        ("first_error_time", "fs.ext4.first_error_at"),
        ("last_error_time", "fs.ext4.last_error_at"),
    ] {
        if let Ok(t) = read(dir.join(file)).parse::<i64>()
            && t > 0
        {
            p.time_secs(key, t);
        }
    }
}

/// udev writes special characters in labels as `\x20`.
fn decode_hex_escapes(s: &str) -> String {
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(i) = rest.find("\\x") {
        out.extend_from_slice(&rest.as_bytes()[..i]);
        if let Some(b) = rest
            .get(i + 2..i + 4)
            .and_then(|h| u8::from_str_radix(h, 16).ok())
        {
            out.push(b);
            rest = &rest[i + 4..];
        } else {
            out.extend_from_slice(b"\\x");
            rest = &rest[i + 2..];
        }
    }
    out.extend_from_slice(rest.as_bytes());
    String::from_utf8_lossy(&out).into_owned()
}

/// The physical disk under a block device, when there is exactly one.
fn hardware(p: &mut Props, major: u32, minor: u32) {
    if let [dir] = physical(major, minor).as_slice() {
        disk_facts(p, dir);
    }
}

/// The physical disks (`/sys/block/sdb`) under a block device: the disk of a partition, the
/// members of a RAID, LVM or dm-crypt device, the one disk of an Unraid array slot.
fn physical(major: u32, minor: u32) -> Vec<PathBuf> {
    let Ok(mut dev) = fs::canonicalize(format!("/sys/dev/block/{major}:{minor}")) else {
        return Vec::new();
    };
    // A partition's disk is its parent directory.
    if dev.join("partition").exists()
        && let Some(parent) = dev.parent()
    {
        dev = parent.to_path_buf();
    }
    let slaves: Vec<PathBuf> = fs::read_dir(dev.join("slaves"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let source = format!("/dev/{}", e.file_name().to_string_lossy());
            crate::blockdev::numbers(&source)
        })
        .flat_map(|(a, b)| physical(a, b))
        .collect();
    if !slaves.is_empty() {
        return slaves;
    }
    // An Unraid array disk (`md1p1`) is a virtual device over one physical disk.
    let mdstat = read("/proc/mdstat");
    if let Some(name) = dev.file_name().map(|n| n.to_string_lossy().into_owned())
        && let Some(member) = unraid_member(&name, &mdstat)
    {
        let dir = PathBuf::from(format!("/sys/block/{member}"));
        // The driver noted the name when the array started: only that very disk counts.
        let same =
            unraid_id(&member, &mdstat).is_some_and(|(_, id)| Identity::of(&dir).is_unraid_id(&id));
        return if same { vec![dir] } else { Vec::new() };
    }
    vec![dev]
}

/// Every physical disk of this Device, with the Volumes of `roots` that have data on it.
pub(crate) fn disks(roots: &[(PathBuf, u64)]) -> Vec<Disk> {
    let on: Vec<(u64, Vec<PathBuf>)> = roots
        .iter()
        .map(|(root, id)| (*id, disks_under(root)))
        .collect();
    let mdstat = read("/proc/mdstat");
    let mut found: Vec<Disk> = Vec::new();
    let mut dirs: Vec<PathBuf> = fs::read_dir("/sys/block")
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .collect();
    dirs.sort();
    for dir in dirs {
        let name = dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        // Virtual devices (loop, md, dm, zram) have no `device`; optical and floppy drives and
        // the boot areas of eMMC aren't disks.
        let other = name.starts_with("sr") || name.starts_with("fd") || name.contains("boot");
        if other || !dir.join("device").exists() || read_u64(dir.join("size")).unwrap_or(0) == 0 {
            continue;
        }
        let mut p = Props::default();
        disk_facts(&mut p, &dir);
        if let Some((slot, id)) = unraid_id(&name, &mdstat)
            && Identity::of(&dir).is_unraid_id(&id)
        {
            p.text("disk.unraid_slot", &slot);
        }
        let real = fs::canonicalize(&dir).ok();
        let mut disk_id = disk_id(&dir);
        if found.iter().any(|d| d.disk_id == disk_id) {
            // Cheap USB sticks share a serial number.
            disk_id = format!("{disk_id}@{name}");
        }
        found.push(Disk {
            disk_id,
            volume_ids: on
                .iter()
                .filter(|(_, under)| under.iter().any(|u| fs::canonicalize(u).ok() == real))
                .map(|(id, _)| *id)
                .collect(),
            properties: p.into_map(),
        });
    }
    found
}

/// The physical disks with data of the Volume `root` is on: every member of a btrfs filesystem,
/// else the disks under its block device.
fn disks_under(root: &Path) -> Vec<PathBuf> {
    let Some((mount, numbers)) = locate(root) else {
        return Vec::new();
    };
    let members: Vec<PathBuf> = mount
        .filter(|m| m.fs == "btrfs")
        .and_then(|m| fs::read_dir(btrfs_dir(&m.source)?.join("devices")).ok())
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let source = format!("/dev/{}", e.file_name().to_string_lossy());
            crate::blockdev::numbers(&source)
        })
        .flat_map(|(a, b)| physical(a, b))
        .collect();
    if members.is_empty() {
        physical(numbers.0, numbers.1)
    } else {
        members
    }
}

/// Serial number, else World Wide Name, else the device name.
fn disk_id(dir: &Path) -> String {
    let Identity { serial, wwid } = Identity::of(dir);
    if !serial.is_empty() {
        serial
    } else if !wwid.is_empty() {
        wwid
    } else {
        let name = dir.file_name().unwrap_or_default();
        format!("dev:{}", name.to_string_lossy())
    }
}

/// Facts about the disk at `dir` (`/sys/block/sdb`): model, serial, bus, sector sizes, TRIM,
/// temperature, SMART.
fn disk_facts(p: &mut Props, dir: &Path) {
    let dev = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let device = dev.join("device");
    p.text("disk.vendor", &read(device.join("vendor")));
    p.text("disk.model", &read(device.join("model")));
    if !p.has("disk.model") {
        p.text("disk.model", &read(device.join("name"))); // SD/eMMC
    }
    let identity = Identity::of(&dev);
    p.text("disk.serial", &identity.serial);
    p.text("disk.wwn", &read(device.join("wwid")));
    for f in ["firmware_rev", "rev", "fwrev"] {
        if !p.has("disk.firmware") {
            p.text("disk.firmware", &read(device.join(f)));
        }
    }
    p.flag("disk.removable", read(dev.join("removable")) == "1");
    match read(dev.join("queue/rotational")).as_str() {
        "1" => p.flag("disk.rotational", true),
        "0" => p.flag("disk.rotational", false),
        _ => {}
    }
    if let Some(n) = read_u64(dev.join("size")) {
        p.uint("disk.size_bytes", n.saturating_mul(512));
    }
    if let Some(n) = read_u64(dev.join("queue/logical_block_size")) {
        p.uint("disk.logical_sector_bytes", n);
    }
    if let Some(n) = read_u64(dev.join("queue/physical_block_size")) {
        p.uint("disk.physical_sector_bytes", n);
    }
    if let Some(n) = read_u64(dev.join("queue/discard_max_bytes")) {
        p.flag("disk.trim", n > 0);
    }
    let sys_path = dev.to_string_lossy().into_owned();
    let (bus, port) = bus_and_port(&sys_path);
    p.text(
        "disk.bus",
        match (bus, read(device.join("type")).as_str()) {
            ("sd", "MMC") => "emmc",
            (b, _) => b,
        },
    );
    p.text("disk.port", &port);
    if bus == "usb" {
        // The USB device directory (with `speed`, in Mbit/s) is an ancestor of the block device.
        if let Some(mbps) = dev
            .ancestors()
            .map(|a| read(a.join("speed")))
            .find(|s| !s.is_empty())
            .and_then(|s| s.parse::<f64>().ok())
        {
            p.float("disk.usb_speed_mbps", mbps);
        }
    }
    if bus == "sd" {
        mmc(p, &device);
    }
    temperature(p, &device);
    if let Some(name) = dev.file_name() {
        let disk = format!("/dev/{}", name.to_string_lossy());
        p.text("disk.device", &disk);
        let node = crate::blockdev::node(&disk);
        // A USB enclosure has a serial number of its own, and some disks give the kernel none:
        // then the device number alone, which `node` matched, says which disk it is.
        let unchecked = bus == "usb" || identity.is_empty();
        crate::smart::fill(
            p,
            &disk_id(&dev),
            node.as_deref().and_then(Path::to_str),
            |v| unchecked || identity.matches(v),
        );
    }
}

/// SD card and eMMC identity registers (CID), as the mmc driver publishes them.
fn mmc(p: &mut Props, device: &Path) {
    for (file, key) in [
        ("manfid", "disk.mmc.manufacturer_id"),
        ("oemid", "disk.mmc.oem_id"),
    ] {
        if let Some(n) = read(device.join(file))
            .strip_prefix("0x")
            .and_then(|h| i64::from_str_radix(h, 16).ok())
        {
            p.int(key, n);
        }
    }
    let date = read(device.join("date"));
    p.text("disk.mmc.manufactured", &date);
    if let Some(secs) = month_start(&date) {
        p.time_secs("disk.manufactured_at", secs);
    }
    p.text("disk.mmc.cid", &read(device.join("cid")));
    p.text("disk.mmc.type", &read(device.join("type")));
    p.text("disk.mmc.hardware_revision", &read(device.join("hwrev")));
    // eMMC wear: `life_time` holds two estimates (type A, type B) in 10 % steps (0x01 = 0-10 %
    // used … 0x0B = exceeded); `pre_eol_info` 1 normal, 2 warning, 3 urgent.
    let life = read(device.join("life_time"));
    let mut est = life
        .split_whitespace()
        .filter_map(|h| i64::from_str_radix(h.trim_start_matches("0x"), 16).ok());
    if let Some(a) = est.next() {
        p.int("disk.mmc.life_time_a", a);
    }
    if let Some(b) = est.next() {
        p.int("disk.mmc.life_time_b", b);
    }
    if let Ok(n) = i64::from_str_radix(
        read(device.join("pre_eol_info")).trim_start_matches("0x"),
        16,
    ) {
        p.int("disk.mmc.pre_eol_info", n);
    }
}

/// The first second (UTC) of the month in an MMC date such as `03/2021`.
fn month_start(date: &str) -> Option<i64> {
    let (m, y) = date.trim().split_once('/')?;
    let (m, y): (i64, i64) = (m.parse().ok()?, y.parse().ok()?);
    if !(1..=12).contains(&m) || !(1970..=9999).contains(&y) {
        return None;
    }
    // Days from 1970-01-01 to the first of the month (civil calendar, Howard Hinnant's method).
    let (y, m) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * m + 2) / 5;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some((era * 146_097 + doe - 719_468) * 86_400)
}

/// Drive temperature from the kernel's hwmon (`NVMe`, or SATA with `drivetemp`), in millidegrees.
fn temperature(p: &mut Props, device: &Path) {
    let hwmon = fs::read_dir(device.join("hwmon"))
        .into_iter()
        .chain(fs::read_dir(device.join("device/hwmon")))
        .flatten()
        .flatten()
        .next();
    if let Some(h) = hwmon
        && let Ok(milli) = read(h.path().join("temp1_input")).parse::<i32>()
    {
        p.float("disk.temperature_c", f64::from(milli) / 1000.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mmc_dates_are_month_starts() {
        assert_eq!(month_start("01/1970"), Some(0));
        assert_eq!(month_start("03/2021"), Some(1_614_556_800));
        assert_eq!(month_start("12/2024"), Some(1_733_011_200));
        assert_eq!(month_start("13/2021"), None);
        assert_eq!(month_start("junk"), None);
    }

    #[test]
    fn hex_escapes_in_labels() {
        assert_eq!(decode_hex_escapes("My\\x20Disk"), "My Disk");
        assert_eq!(decode_hex_escapes("D\\xc3\\xa4ten"), "Däten");
        assert_eq!(decode_hex_escapes("odd\\x"), "odd\\x");
    }

    #[test]
    fn btrfs_mount_options() {
        let m = Mount {
            major: 0,
            minor: 40,
            root: "/@home".into(),
            target: "/home".into(),
            options: "rw,noatime".into(),
            fs: "btrfs".into(),
            source: "/dev/does-not-exist".into(),
            super_options: "rw,compress=zstd:3,ssd,space_cache=v2,subvolid=257,subvol=/@home"
                .into(),
        };
        let mut p = Props::default();
        btrfs(&mut p, &m);
        assert_eq!(p.get_text("fs.btrfs.subvolume"), Some("/@home"));
        assert_eq!(p.get_int("fs.btrfs.subvolume_id"), Some(257));
        assert_eq!(p.get_text("fs.btrfs.compression"), Some("zstd:3"));
    }
}
