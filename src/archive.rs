//! Archive indexing, like the Everything 1.5 alpha's: the Entries inside zip, tar and tar.gz
//! files are indexed as if the archive were a Folder, so a path reads `…/photos.zip/2024/a.jpg`.
//! Opt-in (`--archives`). Only the archive's directory is read where the format allows it (zip:
//! the central directory, no decompression); tar.gz is decompressed as a stream. Nested
//! archives are expanded up to [`MAX_DEPTH`] levels when they're small enough to read into memory.
//!
//! Limits guard against archive bombs: [`MAX_ENTRIES`] per archive, [`MAX_STREAM`] decompressed
//! bytes per tar.gz, [`MAX_NESTED`] bytes for a nested archive.
//!
//! Local IDs: an Entry inside an archive gets `TAG | hash(archive Local ID, inner path)`, with the
//! top bit set, so it can't collide with an inode and stays the same across Reconciles while the
//! archive keeps its Local ID. Deleting or changing the archive drops its old Entries the way a
//! Folder's are (the Server deletes the subtree; a Reconcile drops what it didn't see).

// The NTFS Change Source (Windows) doesn't expand archives yet; only Unix walks call this.
#![cfg_attr(windows, allow(dead_code))]

use std::collections::HashMap;
use std::io::{Read, Seek};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use findex_proto::v1::{Attributes, EntryKind, EntryRecord, NameEncoding, RawName};

/// Entries read from one archive at most (nested ones included).
pub(crate) const MAX_ENTRIES: usize = 100_000;
/// Decompressed bytes read from one compressed tar at most.
pub(crate) const MAX_STREAM: u64 = 4 << 30;
/// Largest nested archive read into memory.
pub(crate) const MAX_NESTED: u64 = 64 << 20;
/// Largest compressed tar walked (a tar.gz must be decompressed to list it).
pub(crate) const MAX_TGZ: u64 = 1 << 30;
/// Archive levels expanded (an archive inside an archive is level 2).
pub(crate) const MAX_DEPTH: u32 = 2;
/// The top bit marks Local IDs of Entries inside archives.
pub(crate) const TAG: u64 = 1 << 63;

static ENABLED: AtomicBool = AtomicBool::new(false);

/// Turns archive indexing on for this process (`--archives`).
pub fn enable(on: bool) {
    ENABLED.store(on, Ordering::Relaxed);
}

#[must_use]
pub(crate) fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Zip,
    Tar,
    TarGz,
}

fn format_of(name: &[u8]) -> Option<Format> {
    let n = String::from_utf8_lossy(name).to_ascii_lowercase();
    let (stem, ext) = n.rsplit_once('.')?;
    match ext {
        "zip" | "jar" | "cbz" | "epub" => Some(Format::Zip),
        "tar" => Some(Format::Tar),
        "tgz" => Some(Format::TarGz),
        "gz" if stem.rsplit_once('.').is_some_and(|(_, e)| e == "tar") => Some(Format::TarGz),
        _ => None,
    }
}

/// True when a File of this name is an archive findex can expand.
#[must_use]
pub(crate) fn is_archive(name: &[u8]) -> bool {
    format_of(name).is_some()
}

/// FNV-1a over the archive's Local ID and the inner path.
fn inner_id(archive: u64, path: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in archive.to_le_bytes().iter().chain(path.as_bytes()) {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    TAG | (h & !TAG) | 1
}

/// One Entry as listed by an archive.
struct Item {
    path: String,
    folder: bool,
    size: u64,
    mtime_ns: Option<i64>,
}

/// Turns archive listings into records under `archive_id`, adding Folders a listing only implies.
struct Builder<'a> {
    archive_id: u64,
    folders: HashMap<String, u64>,
    emit: &'a mut dyn FnMut(EntryRecord) -> anyhow::Result<()>,
    count: usize,
}

impl Builder<'_> {
    fn folder(&mut self, path: &str) -> anyhow::Result<u64> {
        if path.is_empty() {
            return Ok(self.archive_id);
        }
        if let Some(id) = self.folders.get(path) {
            return Ok(*id);
        }
        let (parent, name) = path.rsplit_once('/').unwrap_or(("", path));
        let parent_id = self.folder(parent)?;
        let id = inner_id(self.archive_id, path);
        self.folders.insert(path.to_owned(), id);
        self.record(id, parent_id, name, EntryKind::Folder, None, None)?;
        Ok(id)
    }

    fn record(
        &mut self,
        id: u64,
        parent: u64,
        name: &str,
        kind: EntryKind,
        size: Option<u64>,
        mtime_ns: Option<i64>,
    ) -> anyhow::Result<()> {
        self.count += 1;
        (self.emit)(EntryRecord {
            local_id: id,
            parent_local_id: parent,
            name: Some(RawName {
                bytes: name.as_bytes().to_vec(),
                encoding: NameEncoding::Utf8.into(),
            }),
            kind: kind.into(),
            attributes: Some(Attributes {
                size,
                date_modified_ns: mtime_ns,
                ..Attributes::default()
            }),
        })
    }

    /// Adds one listed Entry; returns its Local ID (None when skipped).
    fn add(&mut self, item: &Item) -> anyhow::Result<Option<u64>> {
        // Normalised: no leading `/` or `./`, no `..` (never let a listing climb out).
        let clean: Vec<&str> = item
            .path
            .split(['/', '\\'])
            .filter(|p| !p.is_empty() && *p != ".")
            .collect();
        if clean.is_empty() || clean.contains(&"..") || self.count >= MAX_ENTRIES {
            return Ok(None);
        }
        let path = clean.join("/");
        if item.folder {
            return self.folder(&path).map(Some);
        }
        let (parent, name) = path.rsplit_once('/').unwrap_or(("", path.as_str()));
        let parent_id = self.folder(parent)?;
        let id = inner_id(self.archive_id, &path);
        self.record(
            id,
            parent_id,
            name,
            EntryKind::File,
            Some(item.size),
            item.mtime_ns,
        )?;
        Ok(Some(id))
    }
}

/// Emits the Entries inside the archive at `path` (Local ID `archive_id`). Unreadable or
/// unknown archives emit nothing; only `emit` errors are returned.
pub(crate) fn expand(
    path: &Path,
    archive_id: u64,
    emit: &mut dyn FnMut(EntryRecord) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let Some(format) = path
        .file_name()
        .and_then(|n| format_of(n.as_encoded_bytes()))
    else {
        return Ok(());
    };
    let Ok(file) = std::fs::File::open(path) else {
        return Ok(());
    };
    if format == Format::TarGz && file.metadata().map_or(true, |m| m.len() > MAX_TGZ) {
        return Ok(());
    }
    let mut b = Builder {
        archive_id,
        folders: HashMap::new(),
        emit,
        count: 0,
    };
    let r = walk(format, std::io::BufReader::new(file), &mut b, 1);
    // A broken archive is just a File; the emit error (the connection) is what matters.
    match r {
        Err(e) if e.is::<Stop>() => Err(e.downcast::<Stop>().map_or_else(|e| e, |s| s.0)),
        _ => Ok(()),
    }
}

/// Wraps an `emit` error so it isn't mistaken for a broken archive.
#[derive(Debug)]
struct Stop(anyhow::Error);
impl std::fmt::Display for Stop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}
impl std::error::Error for Stop {}

fn add(b: &mut Builder, item: &Item) -> anyhow::Result<Option<u64>> {
    b.add(item).map_err(|e| Stop(e).into())
}

fn walk<R: Read + Seek>(format: Format, r: R, b: &mut Builder, depth: u32) -> anyhow::Result<()> {
    match format {
        Format::Zip => walk_zip(r, b, depth),
        Format::Tar => walk_tar(r, b, depth),
        Format::TarGz => walk_tar(flate2::read::GzDecoder::new(r), b, depth),
    }
}

fn walk_zip<R: Read + Seek>(r: R, b: &mut Builder, depth: u32) -> anyhow::Result<()> {
    let mut zip = zip::ZipArchive::new(r)?;
    for i in 0..zip.len() {
        if b.count >= MAX_ENTRIES {
            break;
        }
        let Ok(mut f) = zip.by_index(i) else { continue };
        let item = Item {
            path: f
                .name()
                .map(std::borrow::Cow::into_owned)
                .unwrap_or_default(),
            folder: f.is_dir(),
            size: f.size(),
            mtime_ns: f.last_modified().map(zip_time),
        };
        let Some(id) = add(b, &item)? else { continue };
        if !item.folder
            && depth < MAX_DEPTH
            && f.size() <= MAX_NESTED
            && let Some(fmt) = format_of(item.path.as_bytes())
        {
            let mut bytes = Vec::new();
            if (&mut f).take(MAX_NESTED).read_to_end(&mut bytes).is_ok() {
                nested(fmt, bytes, b, id, depth)?;
            }
        }
    }
    Ok(())
}

fn walk_tar<R: Read>(r: R, b: &mut Builder, depth: u32) -> anyhow::Result<()> {
    let mut tar = tar::Archive::new(r.take(MAX_STREAM));
    for entry in tar.entries()? {
        if b.count >= MAX_ENTRIES {
            break;
        }
        let Ok(mut e) = entry else { break };
        let Ok(p) = e.path() else { continue };
        let kind = e.header().entry_type();
        if !(kind.is_file() || kind.is_dir()) {
            continue;
        }
        let item = Item {
            path: p.to_string_lossy().into_owned(),
            folder: kind.is_dir(),
            size: e.size(),
            mtime_ns: e
                .header()
                .mtime()
                .ok()
                .and_then(|s| i64::try_from(s).ok())
                .map(|s| s.saturating_mul(1_000_000_000)),
        };
        let Some(id) = add(b, &item)? else { continue };
        if !item.folder
            && depth < MAX_DEPTH
            && item.size <= MAX_NESTED
            && let Some(fmt) = format_of(item.path.as_bytes())
        {
            let mut bytes = Vec::new();
            if (&mut e).take(MAX_NESTED).read_to_end(&mut bytes).is_ok() {
                nested(fmt, bytes, b, id, depth)?;
            }
        }
    }
    Ok(())
}

/// Expands an archive inside an archive under its own Local ID.
fn nested(fmt: Format, bytes: Vec<u8>, b: &mut Builder, id: u64, depth: u32) -> anyhow::Result<()> {
    let mut inner = Builder {
        archive_id: id,
        folders: HashMap::new(),
        emit: &mut *b.emit,
        count: b.count,
    };
    let r = walk(fmt, std::io::Cursor::new(bytes), &mut inner, depth + 1);
    b.count = inner.count;
    match r {
        Err(e) if e.is::<Stop>() => Err(e),
        _ => Ok(()),
    }
}

/// A zip (DOS) timestamp as Unix nanoseconds, read as UTC (zip has no time zone).
fn zip_time(t: zip::DateTime) -> i64 {
    let days = days_from_civil(
        i64::from(t.year()),
        i64::from(t.month()),
        i64::from(t.day()),
    );
    let secs = days * 86_400
        + i64::from(t.hour()) * 3_600
        + i64::from(t.minute()) * 60
        + i64::from(t.second());
    secs.saturating_mul(1_000_000_000)
}

/// Days since 1970-01-01 (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    fn zip_bytes(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for (name, data) in files {
            w.start_file(*name, zip::write::SimpleFileOptions::default())
                .expect("start");
            w.write_all(data).expect("write");
        }
        w.finish().expect("finish").into_inner()
    }

    fn names(recs: &[EntryRecord]) -> Vec<String> {
        recs.iter()
            .map(|r| String::from_utf8_lossy(&r.name.as_ref().expect("name").bytes).into_owned())
            .collect()
    }

    #[test]
    fn zip_with_implied_folders_and_a_nested_zip() -> anyhow::Result<()> {
        let inner = zip_bytes(&[("deep.txt", b"x")]);
        let outer = zip_bytes(&[
            ("a/b/c.txt", b"hello"),
            ("../evil.txt", b"no"),
            ("inner.zip", &inner),
        ]);
        let dir = std::env::temp_dir().join(format!("findex-archive-{}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        let path = dir.join("outer.zip");
        std::fs::write(&path, outer)?;
        let mut recs = Vec::new();
        expand(&path, 42, &mut |r| {
            recs.push(r);
            Ok(())
        })?;
        std::fs::remove_dir_all(&dir)?;
        assert_eq!(names(&recs), ["a", "b", "c.txt", "inner.zip", "deep.txt"]);
        assert_eq!(recs[0].parent_local_id, 42);
        assert_eq!(recs[1].parent_local_id, recs[0].local_id);
        assert_eq!(recs[2].parent_local_id, recs[1].local_id);
        assert_eq!(
            recs[4].parent_local_id, recs[3].local_id,
            "nested zip is a folder"
        );
        assert!(recs.iter().all(|r| r.local_id & TAG != 0));
        assert_eq!(recs[2].attributes.as_ref().and_then(|a| a.size), Some(5));
        Ok(())
    }

    #[test]
    fn ids_are_stable_and_distinct() {
        assert_eq!(inner_id(1, "a/b"), inner_id(1, "a/b"));
        assert_ne!(inner_id(1, "a/b"), inner_id(2, "a/b"));
        assert_ne!(inner_id(1, "a/b"), inner_id(1, "a/c"));
        assert!(is_archive(b"X.TAR.GZ") && is_archive(b"y.zip") && !is_archive(b"z.txt"));
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
    }

    #[test]
    fn broken_archive_is_just_a_file() -> anyhow::Result<()> {
        let dir = std::env::temp_dir().join(format!("findex-archive-bad-{}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        let path = dir.join("bad.zip");
        std::fs::write(&path, b"not a zip")?;
        let mut n = 0;
        expand(&path, 1, &mut |_| {
            n += 1;
            Ok(())
        })?;
        std::fs::remove_dir_all(&dir)?;
        assert_eq!(n, 0);
        Ok(())
    }
}
