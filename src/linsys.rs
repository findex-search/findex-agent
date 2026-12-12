//! Linux system calls the safe crates don't wrap: fanotify (`fanotify_init`, `fanotify_mark`),
//! `open_by_handle_at`, and the btrfs ioctls (`TREE_SEARCH_V2`, `INO_LOOKUP`, `FS_INFO`). The
//! **only** Linux module allowed to use `unsafe`: each block wraps exactly one call, with its
//! invariants under `// SAFETY:`. What these calls return is parsed in the safe `fanotify` and
//! `btrfs` modules.
#![allow(unsafe_code)]

use std::ffi::CStr;
use std::io;
use std::os::fd::{AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};

/// `fanotify_init(flags, event_f_flags)`.
pub(crate) fn fanotify_init(flags: u32, event_f_flags: u32) -> io::Result<OwnedFd> {
    // SAFETY: plain system call with integer arguments; it returns a new descriptor or -1.
    let fd = unsafe { libc::fanotify_init(flags, event_f_flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh descriptor owned by nobody else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// `fanotify_mark(fd, flags, mask, AT_FDCWD, path)`.
pub(crate) fn fanotify_mark(
    fd: BorrowedFd<'_>,
    flags: u32,
    mask: u64,
    path: &CStr,
) -> io::Result<()> {
    // SAFETY: `fd` is a live fanotify descriptor; `path` is NUL-terminated and outlives the call.
    let r =
        unsafe { libc::fanotify_mark(fd.as_raw_fd(), flags, mask, libc::AT_FDCWD, path.as_ptr()) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Opens the object a file handle names (as fanotify reports it), `O_PATH`, on the filesystem of
/// `mount`. Needs `CAP_DAC_READ_SEARCH`.
pub(crate) fn open_by_handle(
    mount: BorrowedFd<'_>,
    handle_type: i32,
    handle: &[u8],
) -> io::Result<OwnedFd> {
    let bytes =
        u32::try_from(handle.len()).map_err(|_| io::Error::other("file handle too large"))?;
    // `struct file_handle { u32 handle_bytes; i32 handle_type; u8 f_handle[]; }`, 4-byte aligned.
    let mut buf = vec![0u32; 2 + handle.len().div_ceil(4)];
    buf[0] = bytes;
    buf[1] = handle_type.cast_unsigned();
    for (i, chunk) in handle.chunks(4).enumerate() {
        let mut w = [0u8; 4];
        w[..chunk.len()].copy_from_slice(chunk);
        buf[2 + i] = u32::from_ne_bytes(w);
    }
    // SAFETY: `buf` holds a complete `struct file_handle` with `handle_bytes` bytes of payload,
    // is suitably aligned and outlives the call; `mount` is a live descriptor.
    let fd = unsafe {
        libc::open_by_handle_at(
            mount.as_raw_fd(),
            buf.as_mut_ptr().cast::<libc::file_handle>(),
            libc::O_PATH | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh descriptor owned by nobody else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// `_IOWR(BTRFS_IOCTL_MAGIC, 17, struct btrfs_ioctl_search_args_v2)` (104-byte key + `buf_size`).
const BTRFS_IOC_TREE_SEARCH_V2: u32 = 0xC070_9411;
/// `_IOWR(BTRFS_IOCTL_MAGIC, 18, struct btrfs_ioctl_ino_lookup_args)` (4096 bytes).
const BTRFS_IOC_INO_LOOKUP: u32 = 0xD000_9412;
/// `_IOWR(BTRFS_IOCTL_MAGIC, 30, struct btrfs_ioctl_dev_info_args)` (4096 bytes).
const BTRFS_IOC_DEV_INFO: u32 = 0xD000_941E;
/// `_IOR(BTRFS_IOCTL_MAGIC, 31, struct btrfs_ioctl_fs_info_args)` (1024 bytes).
const BTRFS_IOC_FS_INFO: u32 = 0x8400_941F;

/// One ioctl with `arg` as the in/out argument block.
fn ioctl(fd: BorrowedFd<'_>, request: u32, arg: &mut [u64]) -> io::Result<()> {
    // SAFETY: `fd` is a live descriptor; `arg` is a writable, 8-byte aligned buffer at least as
    // large as the argument struct `request` encodes (callers size it from the same layout),
    // and the call is synchronous.
    let r = unsafe {
        libc::ioctl(
            fd.as_raw_fd(),
            libc::c_ulong::from(request),
            arg.as_mut_ptr(),
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// `BTRFS_IOC_TREE_SEARCH_V2`: `key` is the 13-word search key (tree id, objectid/offset/transid
/// ranges, types, item count). Fills `out` (whose length sets `buf_size`) and returns the
/// updated key, whose item count says how many items came back. Needs `CAP_SYS_ADMIN`.
pub(crate) fn btrfs_tree_search(
    fd: BorrowedFd<'_>,
    key: [u64; 13],
    out: &mut Vec<u8>,
) -> io::Result<[u64; 13]> {
    let words = out.len().div_ceil(8);
    let mut arg = vec![0u64; 14 + words];
    arg[..13].copy_from_slice(&key);
    arg[13] = (words * 8) as u64;
    ioctl(fd, BTRFS_IOC_TREE_SEARCH_V2, &mut arg)?;
    let mut key_out = [0u64; 13];
    key_out.copy_from_slice(&arg[..13]);
    out.clear();
    out.extend(arg[14..].iter().flat_map(|w| w.to_ne_bytes()));
    Ok(key_out)
}

/// `BTRFS_IOC_INO_LOOKUP`: the path of Folder `inode` below the root of the subvolume `fd` is
/// on, with a trailing `/` (empty for the subvolume root). Needs `CAP_SYS_ADMIN`.
pub(crate) fn btrfs_ino_lookup(fd: BorrowedFd<'_>, inode: u64) -> io::Result<Vec<u8>> {
    let mut arg = vec![0u64; 4096 / 8];
    arg[1] = inode; // treeid 0: the subvolume of `fd`
    ioctl(fd, BTRFS_IOC_INO_LOOKUP, &mut arg)?;
    let bytes: Vec<u8> = arg[2..].iter().flat_map(|w| w.to_ne_bytes()).collect();
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    Ok(bytes[..end].to_vec())
}

/// `BTRFS_IOC_FS_INFO` with the generation flag (kernel 5.15+): the filesystem's fsid and its
/// current generation (transaction id). Needs no privileges.
pub(crate) fn btrfs_fs_info(fd: BorrowedFd<'_>) -> io::Result<([u8; 16], u64)> {
    /// `BTRFS_FS_INFO_FLAG_GENERATION`.
    const FLAG_GENERATION: u64 = 1 << 1;
    let mut arg = vec![0u64; 1024 / 8];
    arg[6] = FLAG_GENERATION; // `flags` @48
    ioctl(fd, BTRFS_IOC_FS_INFO, &mut arg)?;
    if arg[6] & FLAG_GENERATION == 0 {
        return Err(io::Error::other(
            "kernel doesn't report the btrfs generation (needs 5.15+)",
        ));
    }
    let mut fsid = [0u8; 16];
    fsid[..8].copy_from_slice(&arg[2].to_ne_bytes());
    fsid[8..].copy_from_slice(&arg[3].to_ne_bytes());
    Ok((fsid, arg[7])) // `generation` @56
}

/// One btrfs member as `BTRFS_IOC_DEV_INFO` reports it.
pub(crate) struct BtrfsDevInfo {
    pub(crate) uuid: [u8; 16],
    pub(crate) bytes_used: u64,
    pub(crate) total_bytes: u64,
    /// The member's block device (`/dev/sdb1`); empty when the kernel has none (missing).
    pub(crate) path: String,
}

/// `BTRFS_IOC_DEV_INFO` for member `devid` of the filesystem `fd` is on: `devid` @0, `uuid` @8,
/// `bytes_used` @24, `total_bytes` @32, `path` @3072 (NUL-terminated). Needs no privileges and
/// no access to the member's block device.
pub(crate) fn btrfs_dev_info(fd: BorrowedFd<'_>, devid: u64) -> io::Result<BtrfsDevInfo> {
    let mut arg = vec![0u64; 4096 / 8];
    arg[0] = devid;
    ioctl(fd, BTRFS_IOC_DEV_INFO, &mut arg)?;
    let bytes: Vec<u8> = arg.iter().flat_map(|w| w.to_ne_bytes()).collect();
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&bytes[8..24]);
    let path = &bytes[3072..];
    let end = path.iter().position(|&b| b == 0).unwrap_or(path.len());
    Ok(BtrfsDevInfo {
        uuid,
        bytes_used: arg[3],
        total_bytes: arg[4],
        path: String::from_utf8_lossy(&path[..end]).into_owned(),
    })
}

/// `name_to_handle_at(AT_FDCWD, path, …)`: the file handle of `path` as `(type, bytes)`.
pub(crate) fn name_to_handle(path: &CStr) -> io::Result<(i32, Vec<u8>)> {
    /// `MAX_HANDLE_SZ`.
    const MAX: u32 = 128;
    let mut buf = vec![0u32; 2 + MAX as usize / 4];
    buf[0] = MAX;
    let mut mount_id: libc::c_int = 0;
    // SAFETY: `path` is NUL-terminated; `buf` is an aligned `struct file_handle` with room for
    // `handle_bytes` = MAX_HANDLE_SZ bytes; `mount_id` is a valid out pointer; all outlive the
    // synchronous call.
    let r = unsafe {
        libc::name_to_handle_at(
            libc::AT_FDCWD,
            path.as_ptr(),
            buf.as_mut_ptr().cast::<libc::file_handle>(),
            &raw mut mount_id,
            0,
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    let len = buf[0].min(MAX) as usize;
    let bytes: Vec<u8> = buf[2..]
        .iter()
        .flat_map(|w| w.to_ne_bytes())
        .take(len)
        .collect();
    Ok((buf[1].cast_signed(), bytes))
}
