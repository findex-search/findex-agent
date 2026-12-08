//! The findex Agent as a library: the `findex-agent` binary and the Android app (through
//! `findex-android`) share it. One sync run Scans an Index Root and sends it to the Server;
//! a Watch keeps following changes where the Change Source allows.

mod client;
mod dirinfo;
#[cfg(windows)]
mod ntfs;
pub mod pipe;
mod scan;
mod source;
mod state;
mod usn;

use std::path::Path;

pub use client::Fatal;
pub use scan::Mode;
pub use source::Source;

/// Installs the ring TLS provider for wss:// Server URLs once per process (no-op afterwards).
/// ring is deprecated in rustls for lacking post-quantum key exchange; aws-lc would need a C
/// toolchain in the Windows and Android cross-builds. Revisit when rustls ships a pure-Rust PQ
/// provider.
pub fn init_tls() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Registers this Device with a one-time Enrollment code (pins the Server Identity Key and URL,
/// creates the Device Credential in `state_dir`).
///
/// # Errors
/// Unreadable state, an invalid code, or a refused or unreachable Server.
pub async fn enroll(state_dir: &Path, code: &str) -> anyhow::Result<()> {
    let st = state::State::open(state_dir)?;
    client::enroll_device(&st, code).await
}

/// Syncs `root` once (catch-up from the Server's Cursor where possible, else a full Reconcile)
/// and returns the Entry count; with `watch`, keeps following changes and reconnects until a
/// [`Fatal`] refusal. `source` says who walks `root`: this process, or a helper through a pipe
/// (one-shot only).
///
/// # Errors
/// Unreadable state or root, network failures (one-shot only), and [`Fatal`] refusals.
pub async fn sync(
    state_dir: &Path,
    root: &Path,
    source: Source,
    mode: Mode,
    watch: bool,
) -> anyhow::Result<u64> {
    let st = state::State::open(state_dir)?;
    match (watch, source) {
        (true, Source::Local { excludes }) => watch_forever(&st, root, &excludes, mode).await,
        (true, Source::Piped(..)) => anyhow::bail!("a piped scan can't be watched"),
        (false, source) => client::sync_root(&st, root, source, mode, false).await,
    }
}

/// Keeps a Watch running for days: reconnects with exponential backoff (5 s up to 10 min, reset
/// after a session that lasted 10 minutes) when the Server or the network goes away. Stops only
/// on refusals retrying can't fix ([`client::Fatal`]).
async fn watch_forever(
    st: &state::State,
    root: &Path,
    excludes: &[std::path::PathBuf],
    mode: Mode,
) -> anyhow::Result<u64> {
    const FIRST: std::time::Duration = std::time::Duration::from_secs(5);
    const MAX: std::time::Duration = std::time::Duration::from_secs(600);
    const HEALTHY: std::time::Duration = std::time::Duration::from_secs(600);
    let mut backoff = FIRST;
    loop {
        let started = std::time::Instant::now();
        let Err(e) = client::sync_root(
            st,
            root,
            Source::Local {
                excludes: excludes.to_vec(),
            },
            mode,
            true,
        )
        .await
        else {
            continue; // a Watch only returns on errors
        };
        if e.downcast_ref::<client::Fatal>().is_some() {
            return Err(e);
        }
        if started.elapsed() >= HEALTHY {
            backoff = FIRST;
        }
        // Up to +25 % jitter so several Agents don't reconnect in lockstep.
        let mut r = [0u8; 1];
        let _ = getrandom::fill(&mut r);
        let wait = backoff + backoff * u32::from(r[0]) / 1024;
        tracing::warn!(
            error = format!("{e:#}"),
            retry_secs = wait.as_secs(),
            "sync stopped; reconnecting"
        );
        tokio::time::sleep(wait).await;
        backoff = (backoff * 2).min(MAX);
    }
}
