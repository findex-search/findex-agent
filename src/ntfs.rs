//! Windows NTFS access through the USN journal. The **only** module of the Agent allowed to use
//! `unsafe`: each block wraps exactly one Win32 call, with its invariants under `// SAFETY:`.
//! Parsing of what these calls return lives in the safe `usn` and `dirinfo` modules.
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::io;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_NO_MORE_FILES, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_TAG_INFO, FILE_BASIC_INFO, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_DESCRIPTOR, FILE_ID_DESCRIPTOR_0, FILE_LIST_DIRECTORY,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_STANDARD_INFO,
    FileAttributeTagInfo, FileBasicInfo, FileIdExtdDirectoryInfo, FileIdExtdDirectoryRestartInfo,
    FileIdType, FileStandardInfo, GetFileInformationByHandleEx, GetVolumeInformationW,
    GetVolumeNameForVolumeMountPointW, GetVolumePathNameW, OPEN_EXISTING, OpenFileById,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::{
    FSCTL_QUERY_USN_JOURNAL, FSCTL_READ_USN_JOURNAL, READ_USN_JOURNAL_DATA_V0, USN_JOURNAL_DATA_V0,
};

/// Output buffer per `DeviceIoControl` call.
const BUF: usize = 1 << 20;

/// Journal state as reported by `FSCTL_QUERY_USN_JOURNAL`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Journal {
    pub(crate) id: u64,
    pub(crate) first_usn: i64,
    pub(crate) next_usn: i64,
}

/// An open NTFS volume handle (read-only).
pub(crate) struct Volume {
    handle: HANDLE,
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

impl Volume {
    /// Opens `\\.\X:` for reading. Needs administrator rights (or SYSTEM).
    pub(crate) fn open(letter: char) -> io::Result<Self> {
        let path = wide(&format!(r"\\.\{letter}:"));
        // SAFETY: `path` is a NUL-terminated UTF-16 string that outlives the call; the security
        // attributes and template handle are optional and passed as null.
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { handle })
    }

    /// One `DeviceIoControl` call; returns the bytes written to `out`.
    fn ioctl<I>(&self, code: u32, input: &I, out: &mut [u8]) -> io::Result<usize> {
        let mut returned = 0u32;
        let in_len =
            u32::try_from(size_of::<I>()).map_err(|_| io::Error::other("ioctl input too large"))?;
        let out_len =
            u32::try_from(out.len()).map_err(|_| io::Error::other("ioctl buffer too large"))?;
        // SAFETY: `self.handle` is an open volume handle (closed only in Drop); `input` points to
        // a live `I` of `in_len` bytes; `out` is a live, writable buffer of `out_len` bytes; the
        // call is synchronous (no OVERLAPPED), so no pointer outlives it.
        let ok = unsafe {
            DeviceIoControl(
                self.handle,
                code,
                std::ptr::from_ref(input).cast::<c_void>(),
                in_len,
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

    pub(crate) fn journal(&self) -> io::Result<Journal> {
        let mut out = vec![0u8; size_of::<USN_JOURNAL_DATA_V0>()];
        let n = self.ioctl(FSCTL_QUERY_USN_JOURNAL, &(), &mut out)?;
        let u64_at = |at: usize| {
            out.get(at..at + 8)
                .and_then(|b| b.try_into().ok())
                .map(u64::from_le_bytes)
        };
        let i64_at = |at: usize| {
            out.get(at..at + 8)
                .and_then(|b| b.try_into().ok())
                .map(i64::from_le_bytes)
        };
        match (n >= 24, u64_at(0), i64_at(8), i64_at(16)) {
            (true, Some(id), Some(first_usn), Some(next_usn)) => Ok(Journal {
                id,
                first_usn,
                next_usn,
            }),
            _ => Err(io::Error::other("short USN journal query reply")),
        }
    }

    /// Reads journal records from `start_usn` without waiting. Returns the records and the next
    /// USN to read from.
    pub(crate) fn read(&self, journal_id: u64, start_usn: i64) -> io::Result<(Vec<u8>, i64)> {
        let input = READ_USN_JOURNAL_DATA_V0 {
            StartUsn: start_usn,
            ReasonMask: u32::MAX,
            ReturnOnlyOnClose: 0,
            Timeout: 0,
            BytesToWaitFor: 0,
            UsnJournalID: journal_id,
        };
        let mut out = vec![0u8; BUF];
        let n = self.ioctl(FSCTL_READ_USN_JOURNAL, &input, &mut out)?;
        if n < 8 {
            return Ok((Vec::new(), start_usn));
        }
        let next = out
            .get(0..8)
            .and_then(|b| b.try_into().ok())
            .map_or(start_usn, i64::from_le_bytes);
        out.truncate(n);
        Ok((out.split_off(8.min(n)), next))
    }
}

impl Drop for Volume {
    fn drop(&mut self) {
        // SAFETY: `self.handle` came from a successful CreateFileW and is closed exactly once.
        unsafe {
            CloseHandle(self.handle);
        }
    }
}

/// `ERROR_JOURNAL_ENTRY_DELETED`: the requested USN was already purged from the journal.
pub(crate) const JOURNAL_ENTRY_DELETED: i32 = 1181;

/// An open file or folder handle, closed on drop.
pub(crate) struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle came from a successful CreateFileW/OpenFileById and is closed once.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

/// Opens a folder for listing. Never follows a reparse point (the walk decides separately) and
/// shares read, write and delete, so other programs keep working (a rename of the folder itself
/// may fail while the handle is open, as with any indexer).
pub(crate) fn open_dir(path: &str) -> io::Result<Handle> {
    let w = wide(path);
    // SAFETY: `w` is NUL-terminated and outlives the call; optional pointers are null.
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            FILE_LIST_DIRECTORY,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(Handle(h))
}

/// Reads the next batch of a folder's entries (`restart` for the first call) into `buf`, an
/// 8-byte aligned scratch buffer. Returns `None` when the folder has no more entries.
pub(crate) fn read_dir(
    dir: &Handle,
    restart: bool,
    buf: &mut [u64],
) -> io::Result<Option<Vec<crate::dirinfo::DirEntry>>> {
    let class = if restart {
        FileIdExtdDirectoryRestartInfo
    } else {
        FileIdExtdDirectoryInfo
    };
    let bytes = buf.len().saturating_mul(8);
    let len = u32::try_from(bytes).map_err(|_| io::Error::other("buffer too large"))?;
    // SAFETY: `dir.0` is an open folder handle; `buf` is writable for `len` bytes, 8-byte aligned
    // as the API requires, and outlives the synchronous call.
    let ok = unsafe {
        GetFileInformationByHandleEx(dir.0, class, buf.as_mut_ptr().cast::<c_void>(), len)
    };
    if ok == 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == i32::try_from(ERROR_NO_MORE_FILES).ok() {
            return Ok(None);
        }
        return Err(err);
    }
    // SAFETY: a `[u64]` of `buf.len()` elements is exactly `bytes` initialized bytes, and u8 has
    // no alignment or validity requirements; the shared borrow ends before `buf` is reused.
    let raw = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), bytes) };
    crate::dirinfo::parse(raw)
        .map(Some)
        .ok_or_else(|| io::Error::other("malformed folder listing"))
}

/// Size, times, attributes and reparse tag of one file.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Stat {
    pub(crate) attributes: u32,
    pub(crate) reparse_tag: u32,
    pub(crate) size: i64,
    pub(crate) created: i64,
    pub(crate) modified: i64,
}

fn info<T: Copy>(h: &Handle, class: i32, out: &mut T) -> io::Result<()> {
    let len = u32::try_from(size_of::<T>()).map_err(|_| io::Error::other("struct too large"))?;
    // SAFETY: `out` points to a live, properly aligned `T` of `len` bytes, which is the struct the
    // API writes for `class` (callers pair them); the call is synchronous.
    let ok = unsafe {
        GetFileInformationByHandleEx(h.0, class, std::ptr::from_mut(out).cast::<c_void>(), len)
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Opens a file or folder by its file reference number on the volume of `volume_hint`, never
/// following reparse points.
fn open_by_id(volume_hint: &Handle, frn: u64, access: u32) -> io::Result<Handle> {
    let desc_size = u32::try_from(size_of::<FILE_ID_DESCRIPTOR>()).map_err(io::Error::other)?;
    let desc = FILE_ID_DESCRIPTOR {
        dwSize: desc_size,
        Type: FileIdType,
        Anonymous: FILE_ID_DESCRIPTOR_0 {
            FileId: frn.cast_signed(),
        },
    };
    // SAFETY: `volume_hint.0` is an open handle on the volume; `desc` is a valid descriptor that
    // outlives the call; the security attributes pointer is optional and null.
    let h = unsafe {
        OpenFileById(
            volume_hint.0,
            &raw const desc,
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(Handle(h))
}

/// Opens a folder for listing by its file reference number, so a folder renamed or moved while
/// a Scan runs is still found.
pub(crate) fn open_dir_by_id(volume_hint: &Handle, frn: u64) -> io::Result<Handle> {
    open_by_id(volume_hint, frn, FILE_LIST_DIRECTORY)
}

/// Looks up one file by its file reference number, without following reparse points and
/// without reading content (only `FILE_READ_ATTRIBUTES`), so cloud placeholders stay offline.
pub(crate) fn stat_by_id(volume_hint: &Handle, frn: u64) -> io::Result<Stat> {
    let h = open_by_id(volume_hint, frn, FILE_READ_ATTRIBUTES)?;
    let mut basic = FILE_BASIC_INFO::default();
    let mut standard = FILE_STANDARD_INFO::default();
    let mut tag = FILE_ATTRIBUTE_TAG_INFO::default();
    info(&h, FileBasicInfo, &mut basic)?;
    info(&h, FileStandardInfo, &mut standard)?;
    info(&h, FileAttributeTagInfo, &mut tag)?;
    Ok(Stat {
        attributes: basic.FileAttributes,
        reparse_tag: tag.ReparseTag,
        size: standard.EndOfFile,
        created: basic.CreationTime,
        modified: basic.LastWriteTime,
    })
}

/// The top folder (mount point, such as `D:\\`) of the volume `shown` (no `\\?\` prefix) is on,
/// NUL-terminated.
fn volume_top(shown: &str) -> io::Result<[u16; 261]> {
    let w = wide(shown);
    let mut top = [0u16; 261];
    let len = u32::try_from(top.len()).map_err(io::Error::other)?;
    // SAFETY: `w` is NUL-terminated and outlives the call; `top` is writable for `len` units.
    if unsafe { GetVolumePathNameW(w.as_ptr(), top.as_mut_ptr(), len) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(top)
}

fn utf16_until_nul(b: &[u16]) -> String {
    String::from_utf16_lossy(&b[..b.iter().position(|&c| c == 0).unwrap_or(b.len())])
}

/// What the Agent needs to know about the volume an Index Root is on.
#[derive(Debug, Clone)]
pub(crate) struct VolumeInfo {
    /// Its top folder, such as `D:\\`.
    pub(crate) top: String,
    pub(crate) serial: u32,
    /// As Windows names it: `NTFS`, `FAT32`, `exFAT`, `ReFS`, `Btrfs`, …
    pub(crate) filesystem: String,
}

/// Top folder, serial and filesystem of the volume `root` is on (any filesystem).
pub(crate) fn volume_info(root: &std::path::Path) -> io::Result<VolumeInfo> {
    let shown = root.to_string_lossy();
    let shown = shown.strip_prefix(r"\\?\").unwrap_or(&shown);
    let top = volume_top(shown)?;
    let mut serial = 0u32;
    let mut fs = [0u16; 64];
    let fs_len = u32::try_from(fs.len()).map_err(io::Error::other)?;
    // SAFETY: `top` is NUL-terminated; `serial` is a valid out pointer and `fs` is writable for
    // `fs_len` units; the label, component length and flags outputs are optional and null.
    let ok = unsafe {
        GetVolumeInformationW(
            top.as_ptr(),
            std::ptr::null_mut(),
            0,
            &raw mut serial,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            fs.as_mut_ptr(),
            fs_len,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(VolumeInfo {
        top: utf16_until_nul(&top),
        serial,
        filesystem: utf16_until_nul(&fs),
    })
}

/// The volume GUID path (`\\?\Volume{GUID}\`) of the Volume whose top folder is `root`; `None`
/// when `root` is a folder inside a Volume, or the Volume has no GUID path (network shares).
pub(crate) fn volume_guid_path(root: &std::path::Path) -> Option<String> {
    let shown = root.to_string_lossy();
    let shown = shown.strip_prefix(r"\\?\").unwrap_or(&shown);
    let top = volume_top(shown).ok()?;
    let top_str = utf16_until_nul(&top);
    if top_str.trim_end_matches('\\') != shown.trim_end_matches('\\') {
        return None;
    }
    let mut guid = [0u16; 64];
    // SAFETY: `top` is the NUL-terminated mount point returned above; `guid` is writable for
    // its length (a GUID path needs 50 characters including the NUL).
    let ok = unsafe {
        GetVolumeNameForVolumeMountPointW(
            top.as_ptr(),
            guid.as_mut_ptr(),
            u32::try_from(guid.len()).ok()?,
        )
    };
    if ok == 0 {
        return None;
    }
    let end = guid.iter().position(|&c| c == 0).unwrap_or(guid.len());
    Some(String::from_utf16_lossy(&guid[..end]))
}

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

/// Opens a volume or disk device (`\\.\C:`, `\\.\PhysicalDrive0`) for property queries only,
/// which needs no administrator rights.
fn open_device(path: &str) -> io::Result<Handle> {
    let w = wide(path);
    // SAFETY: `w` is NUL-terminated and outlives the call; security attributes and template are
    // optional (null). Access 0 asks for no data access, only device queries.
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            0,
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

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at + 4)
        .and_then(|s| s.try_into().ok())
        .map(u32::from_le_bytes)
}

fn i16_at(b: &[u8], at: usize) -> Option<i16> {
    b.get(at..at + 2)
        .and_then(|s| s.try_into().ok())
        .map(i16::from_le_bytes)
}

/// The NUL-terminated ASCII string at the offset stored at `field` (0 = absent).
fn c_string_at(b: &[u8], field: usize) -> String {
    let Some(off) = u32_at(b, field).filter(|&o| o != 0) else {
        return String::new();
    };
    let start = off as usize;
    let Some(rest) = b.get(start..) else {
        return String::new();
    };
    let end = rest.iter().position(|&c| c == 0).unwrap_or(rest.len());
    String::from_utf8_lossy(&rest[..end]).trim().to_owned()
}

/// `STORAGE_PROPERTY_QUERY` for a standard query of `property`.
fn property_query(handle: HANDLE, property: i32, out: &mut [u8]) -> io::Result<usize> {
    let q = windows_sys::Win32::System::Ioctl::STORAGE_PROPERTY_QUERY {
        PropertyId: property,
        QueryType: windows_sys::Win32::System::Ioctl::PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    device_ioctl(
        handle,
        windows_sys::Win32::System::Ioctl::IOCTL_STORAGE_QUERY_PROPERTY,
        Some(&q),
        out,
    )
}

/// `CTL_CODE(IOCTL_VOLUME_BASE, 0, METHOD_BUFFERED, FILE_ANY_ACCESS)`; not in windows-sys.
const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;

/// `STORAGE_BUS_TYPE` as a Sources bus name.
fn bus_name(t: u32) -> &'static str {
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

/// Capacity, label, filesystem and disk hardware of the Volume `root` is on.
pub(crate) fn disk_info(root: &std::path::Path) -> (findex_proto::v1::DiskInfo, String) {
    let mut d = findex_proto::v1::DiskInfo::default();
    let shown = root.to_string_lossy();
    let shown = shown.strip_prefix(r"\\?\").unwrap_or(&shown).to_owned();
    let w = wide(&shown);
    let mut top = [0u16; 261];
    let Ok(top_len) = u32::try_from(top.len()) else {
        return (d, String::new());
    };
    // SAFETY: `w` is NUL-terminated and outlives the call; `top` is writable for its length.
    if unsafe { GetVolumePathNameW(w.as_ptr(), top.as_mut_ptr(), top_len) } == 0 {
        return (d, String::new());
    }
    let (mut free, mut total) = (0u64, 0u64);
    // SAFETY: `top` is a NUL-terminated path; both out pointers are valid u64s; the third
    // (total free bytes) is optional and null.
    if unsafe {
        windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(
            top.as_ptr(),
            &raw mut free,
            &raw mut total,
            std::ptr::null_mut(),
        )
    } != 0
    {
        d.total_bytes = total;
        d.free_bytes = free;
    }
    let mut label = [0u16; 261];
    let mut fs = [0u16; 261];
    // SAFETY: `top` is NUL-terminated; `label` and `fs` are writable for the lengths passed; the
    // serial, component length and flags out pointers are optional and null.
    let ok = unsafe {
        GetVolumeInformationW(
            top.as_ptr(),
            label.as_mut_ptr(),
            top_len,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            fs.as_mut_ptr(),
            top_len,
        )
    };
    let utf16 = |b: &[u16]| {
        String::from_utf16_lossy(&b[..b.iter().position(|&c| c == 0).unwrap_or(b.len())])
    };
    let fs_name = if ok == 0 {
        String::new()
    } else {
        utf16(&fs).to_lowercase()
    };
    if ok != 0 {
        d.label = utf16(&label);
    }
    // The volume's device (`\\.\C:`) answers the property queries for the disk under it.
    let top_str = utf16(&top);
    let volume_dev = format!(r"\\.\{}", top_str.trim_end_matches('\\'));
    let Ok(h) = open_device(&volume_dev) else {
        return (d, fs_name);
    };
    let mut buf = vec![0u8; 4096];
    if let Ok(n) = property_query(
        h.0,
        windows_sys::Win32::System::Ioctl::StorageDeviceProperty,
        &mut buf,
    ) {
        // STORAGE_DEVICE_DESCRIPTOR: RemovableMedia @10, Vendor/Product/Serial offsets @12/16/24,
        // BusType @28.
        let b = &buf[..n];
        let vendor = c_string_at(b, 12);
        let product = c_string_at(b, 16);
        d.model = [vendor, product]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        d.serial = c_string_at(b, 24);
        d.removable = b.get(10).is_some_and(|&r| r != 0);
        d.bus = u32_at(b, 28).map(bus_name).unwrap_or_default().into();
    }
    if let Ok(n) = property_query(
        h.0,
        windows_sys::Win32::System::Ioctl::StorageDeviceSeekPenaltyProperty,
        &mut buf,
    ) && n >= 9
    {
        // DEVICE_SEEK_PENALTY_DESCRIPTOR: IncursSeekPenalty @8.
        d.rotational = Some(buf[8] != 0);
    }
    if let Ok(n) = property_query(
        h.0,
        windows_sys::Win32::System::Ioctl::StorageDeviceTemperatureProperty,
        &mut buf,
    ) && n >= 28
    {
        // STORAGE_TEMPERATURE_DATA_DESCRIPTOR: InfoCount @12, first STORAGE_TEMPERATURE_INFO @24,
        // its Temperature @26.
        if i16_at(&buf, 12).is_some_and(|c| c > 0) {
            d.temperature_c = i16_at(&buf, 26).map(i32::from);
        }
    }
    if let Ok(n) = device_ioctl::<u8>(h.0, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, None, &mut buf)
        && n >= 12
    {
        // VOLUME_DISK_EXTENTS: count @0, first DISK_EXTENT's DiskNumber @8.
        if let Some(disk) = u32_at(&buf, 8) {
            d.device = format!(r"\\.\PhysicalDrive{disk}");
            d.port = format!("disk{disk}");
            crate::smart::fill(&mut d, &format!("/dev/pd{disk}"));
        }
    }
    (d, fs_name)
}
