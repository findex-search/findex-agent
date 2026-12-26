//! The findex Agent as a library: the `findex-agent` binary and the Android app (through
//! `findex-android`) share it. One sync run Scans an Index Root and sends it to the Server;
//! a Watch keeps following changes where the Change Source allows.

pub mod archive;
mod bitlocker;
#[cfg(unix)]
mod blockdev;
mod boot;
mod btrfs;
mod client;
mod conn;
pub mod control;
mod dirinfo;
mod disk;
#[cfg(unix)]
mod extsb;
mod fanotify;
mod fscaps;
mod idcache;
pub mod ipc;
#[cfg(target_os = "linux")]
mod linbackend;
#[cfg(target_os = "linux")]
mod linrecover;
#[cfg(target_os = "linux")]
mod linsys;
#[cfg(target_os = "linux")]
mod linwatch;
#[cfg(windows)]
mod ntfs;
pub mod pipe;
pub mod power;
mod props;
mod scan;
mod serve;
mod smart;
mod source;
mod state;
#[cfg(unix)]
mod sysfs;
mod thumbs;
mod usn;
#[cfg(windows)]
mod windisk;
mod winids;
#[cfg(windows)]
mod winipc;
#[cfg(any(windows, test))]
mod winstorage;
mod winwalk;

use std::path::Path;

pub use client::Fatal;
pub use control::{Control, Phase};
pub use scan::Mode;
pub use serve::Serve;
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

/// Syncs every Index Root in `roots` (one session, one Volume each) once (catch-up from the Server's Cursor where possible, else a full Reconcile)
/// and returns the Entry count; with `watch`, keeps following changes and reconnects until a
/// [`Fatal`] refusal. `source` says who walks `root`: this process, or a helper through a pipe
/// (one-shot only). `serve` keeps a one-shot sync connected afterwards (with `resync`) and says
/// whether File content may be served while connected.
///
/// # Errors
/// Unreadable state or root, network failures (one-shot only), and [`Fatal`] refusals.
pub async fn sync(
    state_dir: &Path,
    roots: &[std::path::PathBuf],
    source: Source,
    mode: Mode,
    watch: bool,
    serve: &Serve,
) -> anyhow::Result<u64> {
    let st = state::State::open(state_dir)?;
    // The Agent's own state (Device Credential) is never served, even inside an Index Root.
    let mut serve = serve.clone();
    if let Ok(dir) = std::fs::canonicalize(state_dir) {
        serve.deny.push(dir);
    }
    let serve = &serve;
    let stay = watch || serve.resync.is_some();
    #[cfg(target_os = "linux")]
    if watch && let Source::Local { excludes } = &source {
        linwatch::enable(state_dir, excludes);
    }
    match (stay, source) {
        (true, Source::Local { excludes }) => {
            stay_connected(&st, roots, &excludes, mode, watch, serve).await
        }
        (true, Source::Piped(..)) => anyhow::bail!("a piped scan can't stay connected"),
        (false, source) => client::sync_root(&st, roots, source, mode, false, serve).await,
    }
}

/// Tells the Server this Device is reachable, without syncing (a short connection), and, with
/// `push`, where to wake it (a `UnifiedPush` endpoint; `Some("")` forgets it).
///
/// # Errors
/// Unreadable state, connection errors, [`Fatal`] refusals.
pub async fn check_in(state_dir: &Path, push: Option<&str>) -> anyhow::Result<()> {
    let st = state::State::open(state_dir)?;
    client::check_in(&st, push).await
}

/// Keeps this Device connected without syncing (it shows as `online`) until the future is
/// dropped or a refusal ends it. Used by the Android app while it's on screen. `roots` bound
/// what Transfers may serve, when `serve` allows any; `push` reports the wake-up endpoint.
///
/// # Errors
/// Unreadable state, connection errors, [`Fatal`] refusals.
pub async fn stay_online(
    state_dir: &Path,
    roots: &[std::path::PathBuf],
    serve: &Serve,
    push: Option<&str>,
) -> anyhow::Result<()> {
    let st = state::State::open(state_dir)?;
    let mut serve = serve.clone();
    if let Ok(dir) = std::fs::canonicalize(state_dir) {
        serve.deny.push(dir);
    }
    client::stay_online(&st, &serve, roots, push).await
}

/// Keeps a Watch (or a serving Agent) running for days: reconnects with exponential backoff (5 s up to 10 min, reset
/// after a session that lasted 10 minutes) when the Server or the network goes away. Stops only
/// on refusals retrying can't fix ([`client::Fatal`]).
async fn stay_connected(
    st: &state::State,
    roots: &[std::path::PathBuf],
    excludes: &[std::path::PathBuf],
    mode: Mode,
    watch: bool,
    serve: &Serve,
) -> anyhow::Result<u64> {
    const FIRST: std::time::Duration = std::time::Duration::from_secs(5);
    const MAX: std::time::Duration = std::time::Duration::from_secs(600);
    const HEALTHY: std::time::Duration = std::time::Duration::from_secs(600);
    let mut backoff = FIRST;
    let control = serve.control.clone();
    if let (Some(c), Ok(url)) = (&control, st.server_url()) {
        c.set_server(&url);
    }
    loop {
        // Paused by the UI: stay disconnected until it resumes.
        if let Some(c) = &control {
            loop {
                if c.paused() {
                    c.set(Phase::Paused, "");
                } else if let Some(why) = c.held() {
                    c.set(Phase::Paused, why);
                } else {
                    break;
                }
                c.changed().await;
            }
            c.set(Phase::Connecting, "");
        }
        let mode = match &control {
            Some(c) if c.take_active() => Mode::Active,
            _ => mode,
        };
        let started = std::time::Instant::now();
        let session = client::sync_root(
            st,
            roots,
            Source::Local {
                excludes: excludes.to_vec(),
            },
            mode,
            watch,
            serve,
        );
        let result = match &control {
            // Pause and "sync now" end the session; the loop then waits or reconnects at once.
            Some(c) => tokio::select! {
                r = session => r,
                () = c.changed() => {
                    backoff = FIRST;
                    continue;
                }
            },
            None => session.await,
        };
        let Err(e) = result else {
            continue; // staying connected only ends on errors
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
        if let Some(c) = &control {
            c.set(Phase::Waiting, format!("{e:#}"));
            // "Sync now" or a pause cuts the wait short.
            let _ = tokio::time::timeout(wait, c.changed()).await;
            backoff = (backoff * 2).min(MAX);
            continue;
        }
        tokio::time::sleep(wait).await;
        backoff = (backoff * 2).min(MAX);
    }
}
