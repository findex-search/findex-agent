//! Volume Properties on Windows: capacity and filesystem through `GetDiskFreeSpace(Ex)W` and
//! `GetVolumeInformationW`, partition and disk through the volume and storage IOCTLs (all of which
//! need no data access, so no administrator rights), NTFS volume data through
//! `FSCTL_GET_NTFS_VOLUME_DATA`, and SMART through smartctl. An OS-API module: each `unsafe`
//! block wraps one Win32 call, with its invariants under `// SAFETY:`. The buffers are parsed in
//! the safe `crate::winstorage`.
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::io;
use std::path::Path;

use windows_sys::Wdk::Storage::FileSystem::NtFsControlFile;
use windows_sys::Win32::Foundation::{GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, GetDiskFreeSpaceExW, GetDiskFreeSpaceW,
    GetVolumeInformationW, GetVolumePathNameW, OPEN_EXISTING,
};
use windows_sys::Win32::System::IO::{DeviceIoControl, IO_STATUS_BLOCK};
use windows_sys::Win32::System::Ioctl::{
    FSCTL_GET_NTFS_VOLUME_DATA, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, IOCTL_DISK_GET_PARTITION_INFO_EX,
    IOCTL_STORAGE_QUERY_PROPERTY, PropertyStandardQuery, STORAGE_PROPERTY_QUERY,
    StorageAccessAlignmentProperty, StorageDeviceProperty, StorageDeviceSeekPenaltyProperty,
    StorageDeviceTemperatureProperty, StorageDeviceTrimProperty,
};

use crate::ntfs::{Handle, wide};
use crate::props::Props;
use crate::winstorage as parse;

/// `CTL_CODE(IOCTL_VOLUME_BASE, 0, METHOD_BUFFERED, FILE_ANY_ACCESS)`; not in windows-sys.
const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;

/// One `DeviceIoControl` call on `handle`; returns the bytes written to `out`.
fn device_ioctl<I>(
    handle: HANDLE,
    code: u32,
    input: Option<&I>,
    out: &mut [u8],
) -> io::Result<usize> {
    let mut returned = 0u32;
    let (ptr, len) = match input {
        Some(i) => (
            std::ptr::from_ref(i).cast::<c_void>(),
            u32::try_from(size_of::<I>()).map_err(|_| io::Error::other("ioctl input too large"))?,
        ),
        None => (std::ptr::null(), 0),
    };
    let out_len =
        u32::try_from(out.len()).map_err(|_| io::Error::other("ioctl buffer too large"))?;
    // SAFETY: `handle` is open for the duration of the call; `ptr` is null with length 0 or points
    // to a live `I` of `len` bytes; `out` is a live, writable buffer of `out_len` bytes; the call
    // is synchronous (no OVERLAPPED), so no pointer outlives it.
    let ok = unsafe {
        DeviceIoControl(
            handle,
            code,
            ptr,
            len,
            out.as_mut_ptr().cast::<c_void>(),
            out_len,
            &raw mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(returned as usize)
}

/// One `NtFsControlFile` call on `handle` without input: a file system control request, which
/// `DeviceIoControl` would send as a device request for codes whose device type is not
/// `FILE_DEVICE_FILE_SYSTEM` (`WinBtrfs` then answers `ERROR_INVALID_FUNCTION`). Returns the
/// bytes written to `out`, or all of `out` when the driver doesn't say (`METHOD_OUT_DIRECT`).
fn fs_control(handle: HANDLE, code: u32, out: &mut [u8]) -> io::Result<usize> {
    let out_len =
        u32::try_from(out.len()).map_err(|_| io::Error::other("fsctl buffer too large"))?;
    out.fill(0);
    // SAFETY: an all-zero `IO_STATUS_BLOCK` is a valid value (plain integers and a union of them).
    let mut iosb: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    // SAFETY: `handle` is open for the duration of the call; there is no event, APC or input;
    // `iosb` and `out` (writable, `out_len` bytes) are live; without an event or overlapped I/O
    // on a synchronous handle the call completes before returning, so no pointer outlives it.
    let status = unsafe {
        NtFsControlFile(
            handle,
            std::ptr::null_mut(),
            None,
            std::ptr::null(),
            &raw mut iosb,
            code,
            std::ptr::null(),
            0,
            out.as_mut_ptr().cast::<c_void>(),
            out_len,
        )
    };
    if status < 0 {
        return Err(io::Error::other(format!("NTSTATUS {status:#010x}")));
    }
    Ok(match iosb.Information {
        0 => out.len(),
        n => n.min(out.len()),
    })
}

/// Opens a volume or disk device (`\\.\C:`, `\\.\PhysicalDrive0`) for property queries only,
/// which needs no administrator rights.
fn open_device(path: &str) -> io::Result<Handle> {
    open_with(path, 0)
}

/// Opens a device with `access` (0: queries only; `GENERIC_READ` for filesystem controls such
/// as `FSCTL_GET_NTFS_VOLUME_DATA`, which needs administrator rights or SYSTEM).
fn open_with(path: &str, access: u32) -> io::Result<Handle> {
    let w = wide(path);
    // SAFETY: `w` is NUL-terminated and outlives the call; security attributes and template are
    // optional (null).
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(Handle(h))
}

/// A standard `IOCTL_STORAGE_QUERY_PROPERTY` for `property`; the reply is in `out[..n]`.
fn property_query(handle: HANDLE, property: i32, out: &mut [u8]) -> Option<usize> {
    let q = STORAGE_PROPERTY_QUERY {
        PropertyId: property,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    device_ioctl(handle, IOCTL_STORAGE_QUERY_PROPERTY, Some(&q), out).ok()
}

/// The Volume Properties of the Volume `root` is on, plus its filesystem name.
pub(crate) fn info(root: &Path) -> (Props, String) {
    let mut p = Props::default();
    let shown = root.to_string_lossy();
    let shown = shown.strip_prefix(r"\\?\").unwrap_or(&shown).to_owned();
    let w = wide(&shown);
    let mut top = [0u16; 261];
    let Ok(top_len) = u32::try_from(top.len()) else {
        return (p, String::new());
    };
    // SAFETY: `w` is NUL-terminated and outlives the call; `top` is writable for its length.
    if unsafe { GetVolumePathNameW(w.as_ptr(), top.as_mut_ptr(), top_len) } == 0 {
        return (p, String::new());
    }
    let top_str = parse::utf16(&top);
    if top_str.len() == 3 && top_str.ends_with(":\\") {
        p.text("partition.letter", &top_str[..2]);
        crate::bitlocker::fill(&mut p, &top_str[..2]);
    }
    capacity(&mut p, &top);
    let fs_name = volume_information(&mut p, &top, top_len);
    if let Some(name) = crate::disk::display_name(&shown, &top_str, p.get_text("partition.label")) {
        p.text("volume.display_name", &name);
    }
    // The volume's device (`\\.\C:`) answers the partition, filesystem and storage queries.
    let volume_dev = format!(r"\\.\{}", top_str.trim_end_matches('\\'));
    let Ok(h) = open_device(&volume_dev) else {
        return (p, fs_name);
    };
    let mut buf = vec![0u8; 4096];
    if let Ok(n) = device_ioctl::<u8>(h.0, IOCTL_DISK_GET_PARTITION_INFO_EX, None, &mut buf) {
        parse::partition_info(&mut p, &buf[..n]);
    }
    if fs_name == "ntfs"
        && let Ok(r) = open_with(&volume_dev, GENERIC_READ)
        && let Ok(n) = device_ioctl::<u8>(r.0, FSCTL_GET_NTFS_VOLUME_DATA, None, &mut buf)
    {
        parse::ntfs_volume_data(&mut p, &buf[..n]);
    }
    if fs_name == "btrfs" {
        winbtrfs(&mut p, &top_str, &mut buf);
    }
    storage(&mut p, h.0, &mut buf);
    if let Ok(n) = device_ioctl::<u8>(h.0, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, None, &mut buf)
        && let Some(disk) = parse::disk_extents(&mut p, &buf[..n])
    {
        let device = format!(r"\\.\PhysicalDrive{disk}");
        if let Ok(d) = open_device(&device) {
            physical(&mut p, d.0, u64::from(disk), &mut buf);
        }
        crate::boot::disk_header(&mut p, &device);
    }
    crate::boot::efi_bootloaders(&mut p, Path::new(&top_str));
    (p, fs_name)
}

/// Facts about the open disk `\\\\.\\PhysicalDrive<disk>`: geometry, storage properties, SMART.
/// smartctl's `/dev/pd<disk>` is the same Windows disk number.
fn physical(p: &mut Props, handle: HANDLE, disk: u64, buf: &mut [u8]) {
    if let Ok(n) = device_ioctl::<u8>(handle, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, None, buf) {
        parse::geometry(p, &buf[..n]);
    }
    p.text("disk.device", &format!(r"\\.\PhysicalDrive{disk}"));
    let id = match p.get_text("disk.serial") {
        Some(serial) => serial.to_owned(),
        None => format!("dev:pd{disk}"),
    };
    crate::smart::fill(p, &id, Some(&format!("/dev/pd{disk}")), |_| true);
}

/// Every physical disk Windows has, with the Volumes of `roots` on it.
pub(crate) fn disks(roots: &[(std::path::PathBuf, u64)]) -> Vec<findex_proto::v1::Disk> {
    /// Windows numbers disks from 0, with gaps after one is unplugged.
    const MAX_DISK: u64 = 64;
    let on: Vec<(u64, String)> = roots
        .iter()
        .filter_map(|(root, id)| Some((*id, info(root).0.get_text("disk.device")?.to_owned())))
        .collect();
    let mut buf = vec![0u8; 4096];
    let mut found: Vec<findex_proto::v1::Disk> = Vec::new();
    for disk in 0..MAX_DISK {
        let device = format!(r"\\.\PhysicalDrive{disk}");
        let Ok(h) = open_device(&device) else {
            continue;
        };
        let mut p = Props::default();
        storage(&mut p, h.0, &mut buf);
        let mut disk_id = match p.get_text("disk.serial") {
            Some(serial) => serial.to_owned(),
            None => format!("dev:pd{disk}"),
        };
        physical(&mut p, h.0, disk, &mut buf);
        if found.iter().any(|d| d.disk_id == disk_id) {
            disk_id = format!("{disk_id}@pd{disk}");
        }
        found.push(findex_proto::v1::Disk {
            disk_id,
            volume_ids: on
                .iter()
                .filter(|(_, d)| *d == device)
                .map(|(id, _)| *id)
                .collect(),
            properties: p.into_map(),
        });
    }
    found
}

/// `WinBtrfs` private FSCTLs: `CTL_CODE(FILE_DEVICE_UNKNOWN, fn, METHOD_OUT_DIRECT,
/// FILE_ANY_ACCESS)` with fn 0x82e (devices), 0x82f (usage) and 0x838 (UUID), sent to the
/// volume's top folder through `NtFsControlFile` (as its shell extension does). Layouts are
/// parsed in `winstorage`.
const FSCTL_BTRFS_GET_DEVICES: u32 = 0x0022_20BA;
const FSCTL_BTRFS_GET_USAGE: u32 = 0x0022_20BE;
const FSCTL_BTRFS_GET_UUID: u32 = 0x0022_20E2;

/// Devices, space per block group type and the UUID of a `WinBtrfs` volume, with the keys the
/// Linux Agent reports from sysfs.
fn winbtrfs(p: &mut Props, top: &str, buf: &mut Vec<u8>) {
    let Ok(dir) = crate::ntfs::open_dir(top) else {
        return;
    };
    buf.resize(64 * 1024, 0);
    if let Ok(n) = fs_control(dir.0, FSCTL_BTRFS_GET_DEVICES, buf) {
        parse::btrfs_devices(p, &buf[..n]);
    }
    if let Ok(n) = fs_control(dir.0, FSCTL_BTRFS_GET_USAGE, buf) {
        parse::btrfs_usage(p, &buf[..n]);
    }
    if let Ok(n) = fs_control(dir.0, FSCTL_BTRFS_GET_UUID, buf) {
        parse::btrfs_uuid(p, &buf[..n]);
    }
}

/// Size, free space and cluster size of the volume at `top` (a NUL-terminated root path).
fn capacity(p: &mut Props, top: &[u16]) {
    let (mut free, mut total) = (0u64, 0u64);
    // SAFETY: `top` is a NUL-terminated path; both out pointers are valid u64s; the third
    // (total free bytes) is optional and null.
    if unsafe {
        GetDiskFreeSpaceExW(
            top.as_ptr(),
            &raw mut free,
            &raw mut total,
            std::ptr::null_mut(),
        )
    } != 0
    {
        p.uint("partition.total_bytes", total);
        p.uint("partition.free_bytes", free);
    }
    let (mut spc, mut bps, mut nfree, mut ntotal) = (0u32, 0u32, 0u32, 0u32);
    // SAFETY: `top` is a NUL-terminated path; the four out pointers are valid u32s.
    if unsafe {
        GetDiskFreeSpaceW(
            top.as_ptr(),
            &raw mut spc,
            &raw mut bps,
            &raw mut nfree,
            &raw mut ntotal,
        )
    } != 0
    {
        p.uint("fs.cluster_bytes", u64::from(spc) * u64::from(bps));
    }
}

/// Label, serial, name limit and flags of the volume at `top`; returns the filesystem name.
fn volume_information(p: &mut Props, top: &[u16], len: u32) -> String {
    let mut label = [0u16; 261];
    let mut fs = [0u16; 261];
    let (mut serial, mut max_name, mut flags) = (0u32, 0u32, 0u32);
    // SAFETY: `top` is NUL-terminated; `label` and `fs` are writable for `len` (their length);
    // the serial, component length and flags out pointers are valid u32s.
    let ok = unsafe {
        GetVolumeInformationW(
            top.as_ptr(),
            label.as_mut_ptr(),
            len,
            &raw mut serial,
            &raw mut max_name,
            &raw mut flags,
            fs.as_mut_ptr(),
            len,
        )
    };
    if ok == 0 {
        return String::new();
    }
    p.text("partition.label", &parse::utf16(&label));
    p.uint("fs.serial", serial.into());
    p.uint("fs.max_name_length", max_name.into());
    parse::fs_flags(p, flags);
    let name = parse::utf16(&fs).to_lowercase();
    parse::fat_uuid(p, &name, serial);
    name
}

/// What the storage stack says about the disk under the volume handle `h`.
fn storage(p: &mut Props, h: HANDLE, buf: &mut [u8]) {
    if let Some(n) = property_query(h, StorageDeviceProperty, buf) {
        parse::device_descriptor(p, &buf[..n]);
    }
    if let Some(n) = property_query(h, StorageAccessAlignmentProperty, buf) {
        parse::access_alignment(p, &buf[..n]);
    }
    // DEVICE_SEEK_PENALTY_DESCRIPTOR: `IncursSeekPenalty` @8.
    if let Some(n) = property_query(h, StorageDeviceSeekPenaltyProperty, buf)
        && n >= 9
    {
        p.flag("disk.rotational", buf[8] != 0);
    }
    // DEVICE_TRIM_DESCRIPTOR: `TrimEnabled` @8.
    if let Some(n) = property_query(h, StorageDeviceTrimProperty, buf)
        && n >= 9
    {
        p.flag("disk.trim", buf[8] != 0);
    }
    if let Some(n) = property_query(h, StorageDeviceTemperatureProperty, buf) {
        parse::temperature(p, &buf[..n]);
    }
}
