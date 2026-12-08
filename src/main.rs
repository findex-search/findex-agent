//! findex-agent (Step A: portable Scan, one-shot sync).
//!
//! Usage:
//! - `findex-agent enroll <state-dir> <code>`: register this Device with the one-time code from
//!   `findex-server enroll` (pins the Server Identity Key and URL; creates the Device Credential).
//! - `findex-agent sync <state-dir> <index-root> [--active] [--watch]`: sync the Index Root (catch
//!   up from the Server's Cursor where the Change Source allows, else a full Reconcile); `--watch`
//!   keeps following changes (NTFS journal). Quiet Mode unless `--active`. `--exclude <path>`
//!   (repeatable, Unix) skips a subtree.
//! - `findex-agent scan <index-root> [--active] [--exclude <path>]…`: write the walk to stdout
//!   in the pipe format (`findex_agent::pipe`), for a sync run in another process.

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
            let source = findex_agent::Source::Local {
                excludes: excludes(&args),
            };
            let n = findex_agent::sync(&dir, &root, source, mode, watch).await?;
            println!(
                "synced {n} entries from {} in {:.1}s ({mode:?} Mode)",
                root.display(),
                t.elapsed().as_secs_f64()
            );
        }
        Some("scan") => {
            let mode = if args.iter().any(|a| a == "--active") {
                Mode::Active
            } else {
                Mode::Quiet
            };
            let root = std::fs::canonicalize(arg(1, "<index-root>")?).context("index root")?;
            findex_agent::pipe::write_scan(
                &root,
                mode,
                &excludes(&args),
                std::io::stdout().lock(),
            )?;
        }
        _ => anyhow::bail!("usage: findex-agent enroll|sync|scan … (see the crate docs)"),
    }
    Ok(())
}

/// Every `--exclude <path>` argument.
fn excludes(args: &[String]) -> Vec<PathBuf> {
    args.windows(2)
        .filter(|w| w[0] == "--exclude")
        .map(|w| PathBuf::from(&w[1]))
        .collect()
}
