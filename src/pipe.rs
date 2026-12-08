//! A Scan streamed between two processes. On Android a small helper runs the walk with more rights
//! than the app (root through `su`, or the shell user through Shizuku) and writes it to a pipe;
//! the app reads it and syncs it with its own Device Credential. The helper never sees the
//! credential or the network.
//!
//! Framing: one tag byte, a little-endian `u32` length, then the payload.
//! - `H`: header, the Volume ID as `u64` LE. Always first.
//! - `R`: one `EntryRecord` (protobuf).
//! - `E`: end, Entry count and skipped count as two `u64` LE. A stream without it is incomplete.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use findex_proto::v1::EntryRecord;
use prost::Message as _;

use crate::scan::{self, Mode, Scanned};

/// Largest frame accepted (one record with a very long name is far below this).
const MAX_FRAME: u32 = 1 << 20;

fn frame(out: &mut impl Write, tag: u8, payload: &[u8]) -> std::io::Result<()> {
    let len = u32::try_from(payload.len())
        .map_err(|_| std::io::Error::other("frame larger than 4 GiB"))?;
    out.write_all(&[tag])?;
    out.write_all(&len.to_le_bytes())?;
    out.write_all(payload)
}

/// Scans `root` (skipping the `excludes` subtrees) and writes it to `out`. Runs in the helper.
///
/// # Errors
/// Unreadable `root` or a closed pipe.
pub fn write_scan(
    root: &Path,
    mode: Mode,
    excludes: &[PathBuf],
    out: impl Write,
) -> anyhow::Result<()> {
    let mut out = std::io::BufWriter::new(out);
    let volume_id = scan::volume_of(root)?;
    frame(&mut out, b'H', &volume_id.to_le_bytes())?;
    let mut buf = Vec::new();
    let scanned = scan::scan(root, mode, excludes, |rec| {
        buf.clear();
        rec.encode(&mut buf)?;
        Ok(frame(&mut out, b'R', &buf)?)
    })?;
    let mut end = scanned.count.to_le_bytes().to_vec();
    end.extend_from_slice(&scanned.skipped.to_le_bytes());
    frame(&mut out, b'E', &end)?;
    out.flush()?;
    Ok(())
}

/// The reading side of [`write_scan`].
pub(crate) struct Reader {
    input: std::io::BufReader<Box<dyn Read + Send>>,
    pub(crate) volume_id: u64,
}

fn read_frame(input: &mut impl Read) -> anyhow::Result<(u8, Vec<u8>)> {
    let mut head = [0u8; 5];
    input
        .read_exact(&mut head)
        .context("the scan helper stopped early")?;
    let [tag, l0, l1, l2, l3] = head;
    let len = u32::from_le_bytes([l0, l1, l2, l3]);
    anyhow::ensure!(len <= MAX_FRAME, "scan helper sent a {len}-byte frame");
    let mut payload = vec![0u8; len as usize];
    input
        .read_exact(&mut payload)
        .context("the scan helper stopped early")?;
    Ok((tag, payload))
}

fn u64_at(bytes: &[u8], at: usize) -> anyhow::Result<u64> {
    let b: [u8; 8] = bytes
        .get(at..at + 8)
        .and_then(|s| s.try_into().ok())
        .context("short frame from the scan helper")?;
    Ok(u64::from_le_bytes(b))
}

impl Reader {
    /// Reads the header.
    ///
    /// # Errors
    /// The helper failed before scanning (unreadable root, missing rights).
    pub(crate) fn open(input: Box<dyn Read + Send>) -> anyhow::Result<Self> {
        let mut input = std::io::BufReader::new(input);
        let (tag, payload) = read_frame(&mut input)?;
        anyhow::ensure!(tag == b'H', "scan helper sent no header");
        Ok(Self {
            input,
            volume_id: u64_at(&payload, 0)?,
        })
    }

    /// Hands every record to `emit` and returns the helper's totals.
    pub(crate) fn scan(
        mut self,
        mut emit: impl FnMut(EntryRecord) -> anyhow::Result<()>,
    ) -> anyhow::Result<Scanned> {
        loop {
            let (tag, payload) = read_frame(&mut self.input)?;
            match tag {
                b'R' => emit(EntryRecord::decode(payload.as_slice())?)?,
                b'E' => {
                    return Ok(Scanned {
                        count: u64_at(&payload, 0)?,
                        cursor: Vec::new(),
                        skipped: u64_at(&payload, 8)?,
                    });
                }
                other => anyhow::bail!("scan helper sent unknown frame {other}"),
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn round_trip_with_excludes() -> anyhow::Result<()> {
        let dir = std::env::temp_dir().join(format!("findex-pipe-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("keep"))?;
        std::fs::create_dir_all(dir.join("skip/deep"))?;
        std::fs::write(dir.join("keep/a.txt"), b"a")?;
        std::fs::write(dir.join("skip/deep/b.txt"), b"b")?;
        let mut bytes = Vec::new();
        write_scan(&dir, Mode::Active, &[dir.join("skip")], &mut bytes)?;
        let reader = Reader::open(Box::new(std::io::Cursor::new(bytes)))?;
        assert_eq!(reader.volume_id, scan::volume_of(&dir)?);
        let mut names = Vec::new();
        let out = reader.scan(|r| {
            names.push(String::from_utf8_lossy(&r.name.unwrap_or_default().bytes).into_owned());
            Ok(())
        })?;
        std::fs::remove_dir_all(&dir)?;
        assert_eq!(out.count, 3, "{names:?}");
        assert!(names.iter().any(|n| n == "a.txt") && names.iter().any(|n| n == "keep"));
        assert!(!names.iter().any(|n| n == "skip" || n == "b.txt"));
        Ok(())
    }

    #[test]
    fn truncated_stream_fails() -> anyhow::Result<()> {
        let mut bytes = Vec::new();
        frame(&mut bytes, b'H', &7u64.to_le_bytes())?;
        let reader = Reader::open(Box::new(std::io::Cursor::new(bytes)))?;
        assert!(reader.scan(|_| Ok(())).is_err());
        Ok(())
    }
}
