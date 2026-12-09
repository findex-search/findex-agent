//! Serving Transfers while the Agent stays connected (`--serve`, `--watch`): the Server relays a
//! Client's request for a File's content, and the Agent streams it back in chunks, never more than
//! the Server's flow-control window allows. Design: <https://findex-search.github.io/transfers>.

use std::collections::HashMap;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::Duration;

use findex_proto::v1::{
    TransferData, TransferError, TransferErrorCode, TransferRequest, agent_message, server_message,
};

/// How the Agent behaves while it stays connected.
#[derive(Debug, Clone, Default)]
pub struct Serve {
    /// Local Policy: serve File content to the Server (off by default).
    pub transfers: bool,
    /// Local Policy: make Live Thumbnails of images for the Server (off by default).
    pub thumbnails: bool,
    /// Never serve these subtrees, in addition to the built-in deny list.
    pub deny: Vec<PathBuf>,
    /// Stay connected after the sync and run a full Reconcile this often (for Change Sources
    /// without a journal). `None`: disconnect after the sync, unless watching.
    pub resync: Option<Duration>,
    /// The UI's handle on this Agent (pause, sync now, status); `None` without a UI.
    pub control: Option<std::sync::Arc<crate::control::Control>>,
}

/// Largest `TransferData` chunk.
const CHUNK: u64 = 256 * 1024;
/// Transfers served at the same time; more are answered with `BUSY`.
const MAX_ACTIVE: usize = 2;

/// Names never served, wherever they are: keys, credentials and password stores.
const DENIED_NAMES: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".git-credentials",
    ".netrc",
    ".env",
    ".pgpass",
    "id_rsa",
    "id_ecdsa",
    "id_ed25519",
];
/// Extensions never served.
const DENIED_EXTENSIONS: &[&str] = &["pem", "key", "kdbx", "p12", "pfx"];

/// One Transfer in progress.
struct Active {
    file: Option<std::fs::File>,
    offset: u64,
    remaining: u64,
    credit: u64,
}

/// The Transfers of one Session.
#[derive(Default)]
pub(crate) struct Transfers {
    active: HashMap<u64, Active>,
    thumbs: crate::thumbs::RateLimit,
}

/// What the Agent sends back for one Server message.
pub(crate) type Reply = (u64, agent_message::Body);

impl Transfers {
    /// True when a Transfer can send its next chunk now.
    /// Transfers in progress.
    pub(crate) fn count(&self) -> usize {
        self.active.len()
    }

    pub(crate) fn ready(&self) -> bool {
        self.active
            .values()
            .any(|a| a.remaining == 0 || a.credit > 0)
    }

    /// Handles a Transfer message from the Server; other messages are ignored.
    pub(crate) async fn handle(
        &mut self,
        body: server_message::Body,
        serve: &Serve,
        roots: &[PathBuf],
    ) -> Option<Reply> {
        match body {
            server_message::Body::TransferRequest(r) => {
                let id = r.transfer_id;
                if !serve.transfers {
                    return Some(error(
                        id,
                        TransferErrorCode::Denied,
                        "transfers are off on this Device",
                    ));
                }
                if self.active.len() >= MAX_ACTIVE {
                    return Some(error(id, TransferErrorCode::Busy, "too many transfers"));
                }
                let (root, deny) = (root_for(roots, &r.path_hint), serve.deny.clone());
                let opened = tokio::task::spawn_blocking(move || open(&r, &root, &deny)).await;
                match opened {
                    Ok(Ok(active)) => {
                        tracing::info!(transfer = id, bytes = active.remaining, "transfer started");
                        self.active.insert(id, active);
                        None
                    }
                    Ok(Err((code, why))) => {
                        tracing::info!(transfer = id, reason = why, "transfer refused");
                        Some(error(id, code, &why))
                    }
                    Err(e) => Some(error(id, TransferErrorCode::Io, &e.to_string())),
                }
            }
            server_message::Body::ThumbnailRequest(r) => {
                let id = r.request_id;
                let (root, deny) = (root_for(roots, &r.path_hint), serve.deny.clone());
                let made = if !serve.thumbnails {
                    Err(crate::thumbs::NoThumbnail::Never(
                        "thumbnails are off on this Device".into(),
                    ))
                } else if !self.thumbs.allow(std::time::Instant::now()) {
                    Err(crate::thumbs::NoThumbnail::Later)
                } else {
                    tokio::task::spawn_blocking(move || crate::thumbs::make(&r, &root, &deny))
                        .await
                        .unwrap_or_else(|e| Err(e.to_string()))
                        .map_err(crate::thumbs::NoThumbnail::from)
                };
                Some((id, crate::thumbs::upload(id, made)))
            }
            server_message::Body::TransferWindow(w) => {
                if let Some(a) = self.active.get_mut(&w.transfer_id) {
                    a.credit = a.credit.saturating_add(w.credit);
                }
                None
            }
            server_message::Body::TransferCancel(c) => {
                self.active.remove(&c.transfer_id);
                None
            }
            _ => None,
        }
    }

    /// Reads and returns the next chunk of one ready Transfer.
    /// Not cancel-safe: the File is moved into a blocking read, so callers must await it fully.
    pub(crate) async fn pump(&mut self) -> Option<Reply> {
        let (&id, a) = self
            .active
            .iter_mut()
            .find(|(_, a)| a.remaining == 0 || a.credit > 0)?;
        let want = a.remaining.min(a.credit).min(CHUNK);
        let Some(file) = a.file.take() else {
            self.active.remove(&id);
            return Some(error(id, TransferErrorCode::Io, "file handle lost"));
        };
        let read = tokio::task::spawn_blocking(move || {
            let mut buf = Vec::new();
            let mut f = file;
            let got = (&mut f).take(want).read_to_end(&mut buf);
            (f, buf, got)
        })
        .await;
        let (file, data) = match read {
            Ok((f, buf, Ok(n))) if n as u64 == want => (f, buf),
            Ok((_, _, Ok(_))) => {
                self.active.remove(&id);
                return Some(error(
                    id,
                    TransferErrorCode::Changed,
                    "the file got shorter",
                ));
            }
            Ok((_, _, Err(e))) => {
                self.active.remove(&id);
                return Some(error(id, TransferErrorCode::Io, &e.to_string()));
            }
            Err(e) => {
                self.active.remove(&id);
                return Some(error(id, TransferErrorCode::Io, &e.to_string()));
            }
        };
        let offset = a.offset;
        a.offset += want;
        a.remaining -= want;
        a.credit -= want;
        a.file = Some(file);
        let last = a.remaining == 0;
        if last {
            self.active.remove(&id);
            tracing::info!(transfer = id, "transfer finished");
        }
        Some((
            id,
            agent_message::Body::TransferData(TransferData {
                transfer_id: id,
                offset,
                data,
                last,
            }),
        ))
    }
}

fn error(id: u64, code: TransferErrorCode, message: &str) -> Reply {
    (
        id,
        agent_message::Body::TransferError(TransferError {
            transfer_id: id,
            code: code.into(),
            message: message.to_owned(),
        }),
    )
}

/// Windows canonical paths carry a `\\?\` prefix the Catalog's paths don't.
fn plain(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    PathBuf::from(s.strip_prefix(r"\\?\").unwrap_or(&s).to_string())
}

/// True for paths the built-in deny list or `deny` forbids.
fn denied(path: &Path, deny: &[PathBuf]) -> bool {
    let names = path.components().any(|c| {
        let c = c.as_os_str().to_string_lossy().to_ascii_lowercase();
        DENIED_NAMES.contains(&c.as_str())
    });
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .is_some_and(|e| DENIED_EXTENSIONS.contains(&e.as_str()));
    names || ext || deny.iter().any(|d| path.starts_with(plain(d)))
}

pub(crate) type Refusal = (TransferErrorCode, String);

/// Which File a request names: the Catalog's path (a hint) and the version it knows.
pub(crate) struct Wanted<'a> {
    pub(crate) path_hint: &'a str,
    #[cfg_attr(
        not(unix),
        expect(dead_code, reason = "Windows doesn't check the file id yet")
    )]
    pub(crate) local_id: u64,
    pub(crate) expected_size: Option<u64>,
    pub(crate) expected_date_modified_ns: Option<i64>,
}

/// The Index Root a requested path lies in (the longest match), so `open_checked` checks against
/// it; with none, the first, which then refuses the path as outside the Index Root.
fn root_for(roots: &[PathBuf], hint: &str) -> PathBuf {
    let hint = Path::new(hint);
    roots
        .iter()
        .filter(|r| hint.starts_with(plain(r)) || hint.starts_with(r))
        .max_by_key(|r| r.as_os_str().len())
        .or_else(|| roots.first())
        .cloned()
        .unwrap_or_default()
}

/// Opens the File a request names after the checks in transfers.md ("Safe open on the Agent"):
/// inside the Index Root, not through a link, not denied, and still the indexed File.
pub(crate) fn open_checked(
    w: &Wanted<'_>,
    root: &Path,
    deny: &[PathBuf],
) -> Result<std::fs::File, Refusal> {
    let not_found = |e: std::io::Error| (TransferErrorCode::NotFound, e.to_string());
    let hint = Path::new(w.path_hint);
    if w.path_hint.is_empty() || !hint.is_absolute() {
        return Err((TransferErrorCode::NotFound, "no path".into()));
    }
    let meta = std::fs::symlink_metadata(hint).map_err(not_found)?;
    if !meta.is_file() {
        return Err((TransferErrorCode::Denied, "not a regular file".into()));
    }
    let canon = plain(&std::fs::canonicalize(hint).map_err(not_found)?);
    let root = plain(&std::fs::canonicalize(root).map_err(not_found)?);
    if !canon.starts_with(&root) {
        return Err((TransferErrorCode::Denied, "outside the Index Root".into()));
    }
    // A link in a parent folder makes the real path differ from the one asked for.
    if canon != hint {
        return Err((
            TransferErrorCode::Denied,
            "the path goes through a link".into(),
        ));
    }
    if denied(&canon, deny) {
        return Err((TransferErrorCode::Denied, "on the deny list".into()));
    }
    let file = std::fs::File::open(&canon).map_err(not_found)?;
    // Checked on the open handle, so a swap after the checks above is noticed.
    let opened = file
        .metadata()
        .map_err(|e| (TransferErrorCode::Io, e.to_string()))?;
    check_identity(w, &opened)?;
    if w.expected_size.is_some_and(|s| s != opened.len()) {
        return Err((
            TransferErrorCode::Changed,
            "size changed since indexing".into(),
        ));
    }
    Ok(file)
}

/// Opens the File of a Transfer and positions it at the requested offset.
fn open(r: &TransferRequest, root: &Path, deny: &[PathBuf]) -> Result<Active, Refusal> {
    let w = Wanted {
        path_hint: &r.path_hint,
        local_id: r.local_id,
        expected_size: r.expected_size,
        expected_date_modified_ns: r.expected_date_modified_ns,
    };
    let mut file = open_checked(&w, root, deny)?;
    let len = file
        .metadata()
        .map_err(|e| (TransferErrorCode::Io, e.to_string()))?
        .len();
    if r.offset > len {
        return Err((TransferErrorCode::NotFound, "offset past the end".into()));
    }
    let available = len - r.offset;
    let remaining = if r.length == 0 {
        available
    } else {
        r.length.min(available)
    };
    file.seek(SeekFrom::Start(r.offset))
        .map_err(|e| (TransferErrorCode::Io, e.to_string()))?;
    Ok(Active {
        file: Some(file),
        offset: r.offset,
        remaining,
        credit: 0,
    })
}

/// The File must be the one indexed: same inode and modification time.
#[cfg(unix)]
fn check_identity(r: &Wanted<'_>, meta: &std::fs::Metadata) -> Result<(), Refusal> {
    use std::os::unix::fs::MetadataExt as _;
    if meta.ino() != r.local_id {
        return Err((
            TransferErrorCode::Changed,
            "another file is at this path now".into(),
        ));
    }
    let mtime_ns = meta
        .mtime()
        .saturating_mul(1_000_000_000)
        .saturating_add(meta.mtime_nsec());
    if r.expected_date_modified_ns.is_some_and(|t| t != mtime_ns) {
        return Err((TransferErrorCode::Changed, "modified since indexing".into()));
    }
    Ok(())
}

/// Windows: the modification time must match. The NTFS file id isn't checked yet
/// [verify: open by id through `OpenFileById` instead of the path].
#[cfg(not(unix))]
fn check_identity(w: &Wanted<'_>, meta: &std::fs::Metadata) -> Result<(), Refusal> {
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_nanos()).ok());
    if w.expected_date_modified_ns
        .is_some_and(|t| Some(t) != mtime_ns)
    {
        return Err((TransferErrorCode::Changed, "modified since indexing".into()));
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn request(path: &Path, local_id: u64) -> TransferRequest {
        TransferRequest {
            transfer_id: 1,
            local_id,
            path_hint: path.to_string_lossy().into_owned(),
            ..TransferRequest::default()
        }
    }

    #[test]
    fn serves_only_the_indexed_file_inside_the_root() {
        use std::os::unix::fs::MetadataExt as _;
        let dir = std::env::temp_dir().join(format!("findex-serve-{}", std::process::id()));
        let root = dir.join("root");
        std::fs::create_dir_all(root.join(".ssh")).expect("mkdir");
        let file = root.join("a.txt");
        std::fs::write(&file, b"hello").expect("write");
        std::fs::write(root.join(".ssh/id"), b"secret").expect("write");
        std::fs::write(dir.join("outside.txt"), b"x").expect("write");
        std::os::unix::fs::symlink(dir.join("outside.txt"), root.join("link.txt")).expect("link");
        let ino = |p: &Path| std::fs::metadata(p).expect("meta").ino();
        let root = std::fs::canonicalize(&root).expect("canon");
        let file = root.join("a.txt");

        let a = open(&request(&file, ino(&file)), &root, &[]).expect("served");
        assert_eq!(a.remaining, 5);
        let code = |r: Result<Active, Refusal>| r.err().map(|e| e.0);
        assert_eq!(
            code(open(&request(&file, 1), &root, &[])),
            Some(TransferErrorCode::Changed)
        );
        let outside = std::fs::canonicalize(dir.join("outside.txt")).expect("canon");
        assert_eq!(
            code(open(&request(&outside, ino(&outside)), &root, &[])),
            Some(TransferErrorCode::Denied)
        );
        let link = root.join("link.txt");
        assert_eq!(
            code(open(&request(&link, 0), &root, &[])),
            Some(TransferErrorCode::Denied)
        );
        let secret = root.join(".ssh/id");
        assert_eq!(
            code(open(&request(&secret, ino(&secret)), &root, &[])),
            Some(TransferErrorCode::Denied)
        );
        assert_eq!(
            code(open(
                &request(&file, ino(&file)),
                &root,
                std::slice::from_ref(&root)
            )),
            Some(TransferErrorCode::Denied)
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn streams_within_the_window() {
        use std::os::unix::fs::MetadataExt as _;
        let dir = std::env::temp_dir().join(format!("findex-pump-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let dir = std::fs::canonicalize(&dir).expect("canon");
        let file = dir.join("b.bin");
        std::fs::write(&file, vec![7u8; 10]).expect("write");
        let ino = std::fs::metadata(&file).expect("meta").ino();
        let serve = Serve {
            transfers: true,
            ..Serve::default()
        };
        let mut t = Transfers::default();
        let req = server_message::Body::TransferRequest(request(&file, ino));
        assert!(
            t.handle(req, &serve, std::slice::from_ref(&dir))
                .await
                .is_none()
        );
        assert!(!t.ready(), "nothing before a window");
        let window = |credit| {
            server_message::Body::TransferWindow(findex_proto::v1::TransferWindow {
                transfer_id: 1,
                credit,
            })
        };
        t.handle(window(4), &serve, std::slice::from_ref(&dir))
            .await;
        let Some((_, agent_message::Body::TransferData(d))) = t.pump().await else {
            panic!("expected data");
        };
        assert_eq!((d.offset, d.data.len(), d.last), (0, 4, false));
        assert!(!t.ready());
        t.handle(window(100), &serve, std::slice::from_ref(&dir))
            .await;
        let Some((_, agent_message::Body::TransferData(d))) = t.pump().await else {
            panic!("expected data");
        };
        assert_eq!((d.offset, d.data.len(), d.last), (4, 6, true));
        assert!(!t.ready());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn picks_the_index_root_a_path_is_in() {
        let roots = [PathBuf::from("/mnt/disk1"), PathBuf::from("/mnt/disk10")];
        assert_eq!(root_for(&roots, "/mnt/disk10/a"), roots[1]);
        assert_eq!(root_for(&roots, "/mnt/disk1/a"), roots[0]);
        assert_eq!(
            root_for(&roots, "/etc/passwd"),
            roots[0],
            "falls back, then refused"
        );
        assert_eq!(root_for(&[], "/x"), PathBuf::new());
    }
}
