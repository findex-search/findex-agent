//! Where a Reconcile's Entries come from: this process walks the Index Root itself, or a helper
//! process with more rights streams its walk through a pipe ([`crate::pipe`]).

use std::io::Read;
use std::path::{Path, PathBuf};

use findex_proto::v1::EntryRecord;

use crate::pipe;
use crate::scan::{self, Mode, Scanned};

/// The Change Source of one sync run.
pub enum Source {
    /// Walk the Index Root here, skipping the `excludes` subtrees.
    Local { excludes: Vec<PathBuf> },
    /// Read a walk another process wrote with [`pipe::write_scan`]. Usable for one Reconcile.
    Piped(Piped),
}

/// A helper's stream, before and after its header was read.
pub struct Piped {
    input: Option<Box<dyn Read + Send>>,
    reader: Option<pipe::Reader>,
}

/// One Reconcile's walk, moved onto the blocking scan thread.
pub(crate) enum Walk {
    Local(Vec<PathBuf>),
    Piped(pipe::Reader),
}

impl Source {
    /// A walk streamed by a helper process.
    #[must_use]
    pub fn piped(input: Box<dyn Read + Send>) -> Self {
        Self::Piped(Piped {
            input: Some(input),
            reader: None,
        })
    }

    pub(crate) fn is_local(&self) -> bool {
        matches!(self, Self::Local { .. })
    }

    /// The Volume ID; for a pipe this reads the helper's header.
    pub(crate) fn volume_id(&mut self, root: &Path) -> anyhow::Result<u64> {
        match self {
            Self::Local { .. } => scan::volume_of(root),
            Self::Piped(p) => {
                if let Some(input) = p.input.take() {
                    p.reader = Some(pipe::Reader::open(input)?);
                }
                p.reader
                    .as_ref()
                    .map(|r| r.volume_id)
                    .ok_or_else(|| anyhow::anyhow!("the scan helper's stream was already used"))
            }
        }
    }

    pub(crate) fn take_walk(&mut self) -> anyhow::Result<Walk> {
        match self {
            Self::Local { excludes } => Ok(Walk::Local(excludes.clone())),
            Self::Piped(p) => p.reader.take().map(Walk::Piped).ok_or_else(|| {
                anyhow::anyhow!("the scan helper's stream supports one Reconcile only")
            }),
        }
    }
}

impl Walk {
    pub(crate) fn run(
        self,
        root: &Path,
        mode: Mode,
        emit: impl FnMut(EntryRecord) -> anyhow::Result<()>,
    ) -> anyhow::Result<Scanned> {
        match self {
            Self::Local(excludes) => scan::scan(root, mode, &excludes, emit),
            Self::Piped(reader) => reader.scan(emit),
        }
    }
}
