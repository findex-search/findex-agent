//! findex-agent (Step A: portable Scan, one-shot sync).
//!
//! Usage:
//! - `findex-agent enroll <state-dir> <code>`: register this Device with the one-time code from
//!   `findex-server enroll` (pins the Server Identity Key and URL; creates the Device Credential).
//! - `findex-agent sync <state-dir> <index-root> [--active] [--watch]`: sync the Index Root (catch
//!   up from the Server's Cursor where the Change Source allows, else a full Reconcile); `--watch`
//!   keeps following changes (NTFS journal). Quiet Mode unless `--active`.

use std::path::PathBuf;

use anyhow::Context as _;
use findex_agent::Mode;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Logs go to stderr so command output (keys, results) stays machine-readable on stdout.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();
    findex_agent::init_tls();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize, what: &str| {
        args.get(i)
            .cloned()
            .with_context(|| format!("missing {what}"))
    };
    match args.first().map(String::as_str) {
        Some("enroll") => {
            findex_agent::enroll(&PathBuf::from(arg(1, "<state-dir>")?), &arg(2, "<code>")?)
                .await?;
            println!("enrolled");
        }
        Some("sync") => {
            let dir = PathBuf::from(arg(1, "<state-dir>")?);
            let mode = if args.iter().any(|a| a == "--active") {
                Mode::Active
            } else {
                Mode::Quiet
            };
            // Absolute, so the announced Mount Point and display paths are unambiguous.
            let root = std::fs::canonicalize(arg(2, "<index-root>")?).context("index root")?;
            let t = std::time::Instant::now();
            let watch = args.iter().any(|a| a == "--watch");
            let n = findex_agent::sync(&dir, &root, mode, watch).await?;
            println!(
                "synced {n} entries from {} in {:.1}s ({mode:?} Mode)",
                root.display(),
                t.elapsed().as_secs_f64()
            );
        }
        _ => anyhow::bail!("usage: findex-agent enroll|sync … (see the crate docs)"),
    }
    Ok(())
}
