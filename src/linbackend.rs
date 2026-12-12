//! The event readers behind a Linux Watch: fanotify (whole filesystem, needs `CAP_SYS_ADMIN`)
//! and inotify (one watch per Folder, up to the inotify watch limit). Each runs a reader thread
//! that collects changed paths into a shared [`Pending`]; the Watch takes them on every tick.

use std::collections::HashMap;
use std::ffi::{CString, OsStr};
use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use crate::fanotify as fan;

/// Distinct paths held between two ticks before the Watch gives up and reconciles.
const PENDING_MAX: usize = 1_000_000;
/// How long a reader waits for events before it checks whether its Watch ended.
const POLL: Duration = Duration::from_millis(500);

/// Paths reported since the last tick, each once in first-seen order, and whether it appeared
/// (created or moved in: a Folder's subtree must be walked).
#[derive(Debug, Default)]
pub(crate) struct Pending {
    order: Vec<(PathBuf, bool)>,
    seen: HashMap<PathBuf, usize>,
    overflow: bool,
}

impl Pending {
    pub(crate) fn add(&mut self, path: PathBuf, appeared: bool) {
        if self.overflow {
            return;
        }
        if let Some(&i) = self.seen.get(&path) {
            self.order[i].1 |= appeared;
        } else if self.order.len() >= PENDING_MAX {
            self.set_overflow();
        } else {
            self.seen.insert(path.clone(), self.order.len());
            self.order.push((path, appeared));
        }
    }

    /// Events were lost: only a Reconcile can tell what changed.
    pub(crate) fn set_overflow(&mut self) {
        self.overflow = true;
        self.order = Vec::new();
        self.seen = HashMap::new();
    }

    /// Everything collected so far; `None` after an overflow.
    pub(crate) fn take(&mut self) -> Option<Vec<(PathBuf, bool)>> {
        if self.overflow {
            return None;
        }
        self.seen.clear();
        Some(std::mem::take(&mut self.order))
    }
}

pub(crate) type Shared = Arc<Mutex<Pending>>;

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn readable(fd: &OwnedFd) -> bool {
    let mut fds = [rustix::event::PollFd::new(fd, rustix::event::PollFlags::IN)];
    let timeout = rustix::event::Timespec {
        tv_sec: 0,
        tv_nsec: i64::try_from(POLL.as_nanos()).unwrap_or(500_000_000),
    };
    matches!(rustix::event::poll(&mut fds, Some(&timeout)), Ok(n) if n > 0)
}

fn cstr(p: &Path) -> std::io::Result<CString> {
    CString::new(p.as_os_str().as_bytes()).map_err(std::io::Error::other)
}

/// Starts a fanotify reader for the filesystem (`filesystem`) or the mount of `canon`, a
/// canonical path. Fails without `CAP_SYS_ADMIN`, on kernels before 5.9, or when the
/// filesystem can't report file handles (btrfs subvolumes refuse filesystem marks: `EXDEV`).
pub(crate) fn start_fanotify(
    canon: &Path,
    filesystem: bool,
    pending: Shared,
    stop: Arc<AtomicBool>,
) -> std::io::Result<()> {
    let fd = crate::linsys::fanotify_init(
        fan::FAN_CLOEXEC | fan::FAN_NONBLOCK | fan::FAN_UNLIMITED_QUEUE | fan::FAN_REPORT_DFID_NAME,
        (libc::O_RDONLY | libc::O_CLOEXEC).cast_unsigned(),
    )?;
    let place = if filesystem {
        fan::FAN_MARK_FILESYSTEM
    } else {
        fan::FAN_MARK_MOUNT
    };
    let path = cstr(canon)?;
    crate::linsys::fanotify_mark(
        fd.as_fd(),
        fan::FAN_MARK_ADD | place,
        fan::WATCH_MASK,
        &path,
    )?;
    // Events name Folders by file handle; resolving them needs `CAP_DAC_READ_SEARCH` too.
    let mount: OwnedFd = std::fs::File::open(canon)?.into();
    let (ty, handle) = crate::linsys::name_to_handle(&path)?;
    drop(crate::linsys::open_by_handle(mount.as_fd(), ty, &handle)?);
    std::thread::Builder::new()
        .name("fanotify".into())
        .spawn(move || fanotify_reader(&fd, &mount, &pending, &stop))?;
    Ok(())
}

/// The path of the Folder a file handle names, as this process sees it.
fn resolve(mount: &OwnedFd, ty: i32, handle: &[u8]) -> Option<PathBuf> {
    let fd = crate::linsys::open_by_handle(mount.as_fd(), ty, handle).ok()?;
    std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())).ok()
}

fn fanotify_reader(fd: &OwnedFd, mount: &OwnedFd, pending: &Shared, stop: &AtomicBool) {
    let mut buf = vec![0u8; 256 * 1024];
    while !stop.load(Ordering::Relaxed) {
        if !readable(fd) {
            continue;
        }
        let n = match rustix::io::read(fd, &mut buf[..]) {
            Ok(n) => n,
            Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => continue,
            Err(e) => {
                tracing::warn!(error = %e, "fanotify read failed; the Watch reconciles");
                lock(pending).set_overflow();
                return;
            }
        };
        let (events, complete) = fan::parse(&buf[..n]);
        let mut resolved = Vec::with_capacity(events.len());
        let mut overflow = !complete;
        for ev in events {
            if ev.overflow() {
                overflow = true;
                continue;
            }
            // A Folder deleted meanwhile can't be opened; its parent's event covers it.
            let Some(dir) = ev.dir.as_ref().and_then(|(ty, h)| resolve(mount, *ty, h)) else {
                continue;
            };
            let path = match &ev.name {
                Some(n) => dir.join(OsStr::from_bytes(n)),
                None => dir,
            };
            resolved.push((path, ev.appeared()));
        }
        let mut p = lock(pending);
        if overflow {
            p.set_overflow();
        }
        for (path, appeared) in resolved {
            p.add(path, appeared);
        }
    }
}

/// inotify watches held by this process across all Index Roots. Each pins a kernel inode, so
/// the whole process stays under one budget.
static WATCHED: AtomicUsize = AtomicUsize::new(0);
/// Upper bound of that budget, whatever the kernel limit (about 1 KB of kernel memory each).
const INOTIFY_MAX: usize = 262_144;

fn unwatch(n: usize) {
    let _ = WATCHED.try_update(Ordering::Relaxed, Ordering::Relaxed, |w| {
        Some(w.saturating_sub(n))
    });
}

/// An inotify reader: one watch per Folder, as many as the watch budget allows.
pub(crate) struct Inotify {
    fd: Arc<OwnedFd>,
    wds: Arc<Mutex<HashMap<i32, PathBuf>>>,
    budget: usize,
    /// Folders that got no watch (budget or kernel limit reached).
    pub(crate) unwatched: u64,
}

/// What an inotify watch asks for.
fn inotify_mask() -> rustix::fs::inotify::WatchFlags {
    use rustix::fs::inotify::WatchFlags as W;
    W::CREATE
        | W::DELETE
        | W::MOVED_FROM
        | W::MOVED_TO
        | W::CLOSE_WRITE
        | W::ATTRIB
        | W::MODIFY
        | W::DELETE_SELF
        | W::MOVE_SELF
        | W::ONLYDIR
        | W::DONT_FOLLOW
        | W::EXCL_UNLINK
}

/// The process's watch budget: three quarters of the per-user limit (other programs need some
/// too), at most [`INOTIFY_MAX`].
pub(crate) fn inotify_budget(max_user_watches: &str) -> usize {
    max_user_watches
        .trim()
        .parse::<usize>()
        .map_or(8192, |n| n / 4 * 3)
        .min(INOTIFY_MAX)
}

impl Inotify {
    pub(crate) fn start(pending: Shared, stop: Arc<AtomicBool>) -> std::io::Result<Self> {
        use rustix::fs::inotify::CreateFlags;
        let fd = Arc::new(rustix::fs::inotify::init(
            CreateFlags::CLOEXEC | CreateFlags::NONBLOCK,
        )?);
        let wds = Arc::new(Mutex::new(HashMap::new()));
        let budget = inotify_budget(
            &std::fs::read_to_string("/proc/sys/fs/inotify/max_user_watches").unwrap_or_default(),
        );
        let (rfd, rwds) = (fd.clone(), wds.clone());
        std::thread::Builder::new()
            .name("inotify".into())
            .spawn(move || inotify_reader(&rfd, &rwds, &pending, &stop))?;
        Ok(Self {
            fd,
            wds,
            budget,
            unwatched: 0,
        })
    }

    /// Watches Folder `path`, unless the process's budget is used up.
    pub(crate) fn watch(&mut self, path: &Path) {
        let mut wds = lock(&self.wds);
        if WATCHED.load(Ordering::Relaxed) >= self.budget {
            self.unwatched += 1;
            return;
        }
        match rustix::fs::inotify::add_watch(&*self.fd, path, inotify_mask()) {
            Ok(wd) => {
                if wds.insert(wd, path.to_path_buf()).is_none() {
                    WATCHED.fetch_add(1, Ordering::Relaxed);
                }
            }
            Err(rustix::io::Errno::NOSPC) => {
                self.budget = WATCHED.load(Ordering::Relaxed);
                self.unwatched += 1;
            }
            Err(_) => {} // gone or unreadable; the next Reconcile sees it
        }
    }
}

impl Drop for Inotify {
    fn drop(&mut self) {
        // The descriptor closes with the reader thread; its watches go with it.
        unwatch(lock(&self.wds).len());
    }
}

/// Moves every watch path below `from` to below `to` (a watched Folder was renamed).
pub(crate) fn rename_prefix(wds: &mut HashMap<i32, PathBuf>, from: &Path, to: &Path) {
    for p in wds.values_mut() {
        if let Ok(rest) = p.strip_prefix(from) {
            *p = if rest.as_os_str().is_empty() {
                to.to_path_buf()
            } else {
                to.join(rest)
            };
        }
    }
}

fn inotify_reader(
    fd: &Arc<OwnedFd>,
    wds: &Mutex<HashMap<i32, PathBuf>>,
    pending: &Shared,
    stop: &AtomicBool,
) {
    use rustix::fs::inotify::ReadFlags as R;
    let mut buf = vec![std::mem::MaybeUninit::<u8>::uninit(); 64 * 1024];
    while !stop.load(Ordering::Relaxed) {
        if !readable(fd) {
            continue;
        }
        let mut found: Vec<(PathBuf, bool)> = Vec::new();
        let mut moved_from: HashMap<u32, PathBuf> = HashMap::new();
        let mut overflow = false;
        {
            let mut reader = rustix::fs::inotify::Reader::new(&**fd, &mut buf);
            let mut w = lock(wds);
            loop {
                let ev = match reader.next() {
                    Ok(ev) => ev,
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(_) => break, // AGAIN: drained
                };
                let flags = ev.events();
                if flags.contains(R::QUEUE_OVERFLOW) {
                    overflow = true;
                    continue;
                }
                if flags.contains(R::IGNORED) {
                    if w.remove(&ev.wd()).is_some() {
                        unwatch(1);
                    }
                    continue;
                }
                let Some(dir) = w.get(&ev.wd()).cloned() else {
                    continue;
                };
                let path = match ev.file_name() {
                    Some(n) if !n.to_bytes().is_empty() => {
                        dir.join(OsStr::from_bytes(n.to_bytes()))
                    }
                    _ => dir,
                };
                if flags.contains(R::ISDIR) && flags.contains(R::MOVED_FROM) {
                    moved_from.insert(ev.cookie(), path.clone());
                }
                if flags.contains(R::ISDIR)
                    && flags.contains(R::MOVED_TO)
                    && let Some(old) = moved_from.remove(&ev.cookie())
                {
                    rename_prefix(&mut w, &old, &path);
                }
                found.push((path, flags.intersects(R::CREATE | R::MOVED_TO)));
            }
            // Folders moved out of the watched tree: their watches would report stale paths.
            for old in moved_from.into_values() {
                let gone: Vec<i32> = w
                    .iter()
                    .filter(|(_, p)| p.starts_with(&old))
                    .map(|(wd, _)| *wd)
                    .collect();
                for wd in gone {
                    // Forgotten here; the IGNORED event that follows finds nothing.
                    let _ = rustix::fs::inotify::remove_watch(&**fd, wd);
                    w.remove(&wd);
                    unwatch(1);
                }
            }
        }
        let mut p = lock(pending);
        if overflow {
            p.set_overflow();
        }
        for (path, appeared) in found {
            p.add(path, appeared);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_dedups_keeps_order_and_overflows() {
        let mut p = Pending::default();
        p.add("/a".into(), false);
        p.add("/b".into(), true);
        p.add("/a".into(), true);
        assert_eq!(
            p.take(),
            Some(vec![
                (PathBuf::from("/a"), true),
                (PathBuf::from("/b"), true)
            ])
        );
        assert_eq!(p.take(), Some(Vec::new()));
        p.set_overflow();
        p.add("/c".into(), false);
        assert_eq!(p.take(), None);
    }

    #[test]
    fn renamed_folders_move_their_watches() {
        let mut wds = HashMap::from([
            (1, PathBuf::from("/r/a")),
            (2, PathBuf::from("/r/a/b")),
            (3, PathBuf::from("/r/ab")),
        ]);
        rename_prefix(&mut wds, Path::new("/r/a"), Path::new("/r/z"));
        assert_eq!(wds[&1], PathBuf::from("/r/z"));
        assert_eq!(wds[&2], PathBuf::from("/r/z/b"));
        assert_eq!(wds[&3], PathBuf::from("/r/ab"));
    }

    #[test]
    fn watch_budget_leaves_room_for_others() {
        assert_eq!(inotify_budget("1048576\n"), INOTIFY_MAX);
        assert_eq!(inotify_budget("100000"), 75_000);
        assert_eq!(inotify_budget("8192"), 6144);
        assert_eq!(inotify_budget("junk"), 8192);
    }
}
