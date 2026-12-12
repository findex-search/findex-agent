//! findex-agent (Step A: portable Scan, one-shot sync).
//!
//! Usage:
//! - `findex-agent enroll <state-dir> <code>`: register this Device with the one-time code from
//!   `findex-server enroll` (pins the Server Identity Key and URL; creates the Device Credential).
//! - `findex-agent sync <state-dir> <index-root>… [--active] [--watch]`: sync the Index Roots (catch
//!   up from the Server's Cursor where the Change Source allows, else a full Reconcile); `--watch`
//!   keeps following changes (USN journal or `ReadDirectoryChangesW` on Windows; fanotify, else
//!   inotify, else periodic Reconciles on Linux). Quiet Mode unless `--active`. `--exclude <path>`
//!   (repeatable, Unix) skips a subtree. `--serve [--resync-minutes <n>]` stays connected after
//!   the sync and reconciles every n minutes (default 60). `--allow-transfers` lets the Server
//!   fetch File content (opening Results) while connected, `--allow-thumbnails` lets it ask for
//!   Live Thumbnails of images; `--transfer-deny <path>` (repeatable)
//!   never serves a subtree. Keys and credential files are never served.
//! - `--archives` on `sync` (Unix walks): index the Entries inside zip, tar and tar.gz files
//!   as if the archive were a Folder.
//! - `--battery-pause [--battery-grace-minutes <n>]` and `--battery-min <percent>` on `sync`
//!   (laptops): hold background syncing while on battery (after n minutes, default 5) or once
//!   the battery is below the level; it resumes on the charger.
//! - `--control [name]` on `sync`: serve the UI's control channel (pause, resume, sync now,
//!   status); `findex-agent control <status|pause|resume|sync-now> [name]` talks to it.
//! - `findex-agent scan <index-root> [--active] [--exclude <path>]…`: write the walk to stdout
//!   in the pipe format (`findex_agent::pipe`), for a sync run in another process.

use std::path::{Path, PathBuf};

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
            // Every path after the state folder, up to the first flag, is an Index Root.
            let mut roots = Vec::new();
            let given: Vec<&String> = args
                .iter()
                .skip(2)
                .take_while(|a| !a.starts_with("--"))
                .collect();
            for r in &given {
                match std::fs::canonicalize(r) {
                    Ok(p) => roots.push(p),
                    // With several roots, one missing (an unplugged disk) doesn't stop the rest.
                    Err(e) if given.len() > 1 => {
                        tracing::warn!(root = %r, error = %e, "index root not found; skipped");
                    }
                    Err(e) => return Err(e).with_context(|| format!("index root {r}")),
                }
            }
            anyhow::ensure!(!roots.is_empty(), "missing <index-root>");
            let t = std::time::Instant::now();
            let watch = args.iter().any(|a| a == "--watch");
            let source = findex_agent::Source::Local {
                excludes: excludes(&args),
            };
            let serve = findex_agent::Serve {
                transfers: args.iter().any(|a| a == "--allow-transfers"),
                thumbnails: args.iter().any(|a| a == "--allow-thumbnails"),
                deny: deny_list(&args),
                resync: args.iter().any(|a| a == "--serve").then(|| {
                    let minutes = number(&args, "--resync-minutes").unwrap_or(60);
                    std::time::Duration::from_secs(minutes.max(1) * 60)
                }),
                control: None,
            };
            let mut serve = serve;
            // `--control [name]`: the UI's channel (pause, resume, sync now, status).
            if let Some(i) = args.iter().position(|a| a == "--control") {
                let name = args
                    .get(i + 1)
                    .filter(|n| !n.starts_with("--"))
                    .cloned()
                    .unwrap_or_else(|| default_control(&dir));
                let control = std::sync::Arc::new(findex_agent::Control::default());
                serve.control = Some(std::sync::Arc::clone(&control));
                tokio::spawn(async move {
                    if let Err(e) = findex_agent::ipc::serve(&name, control).await {
                        tracing::error!(error = format!("{e:#}"), "control channel failed");
                    }
                });
            }
            findex_agent::archive::enable(args.iter().any(|a| a == "--archives"));
            // Battery rules (laptops): hold background syncing on battery.
            let rules = findex_agent::power::Rules {
                only_charging: args.iter().any(|a| a == "--battery-pause"),
                min_level: number(&args, "--battery-min").and_then(|n| u8::try_from(n).ok()),
                grace: std::time::Duration::from_secs(
                    number(&args, "--battery-grace-minutes").unwrap_or(5) * 60,
                ),
            };
            if rules.any() {
                let control = serve
                    .control
                    .get_or_insert_with(|| std::sync::Arc::new(findex_agent::Control::default()));
                tokio::spawn(findex_agent::power::watch(
                    rules,
                    std::sync::Arc::clone(control),
                ));
            }
            let n = findex_agent::sync(&dir, &roots, source, mode, watch, &serve).await?;
            println!(
                "synced {n} entries from {} in {:.1}s ({mode:?} Mode)",
                roots
                    .iter()
                    .map(|r| r.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", "),
                t.elapsed().as_secs_f64()
            );
        }
        Some("control") => {
            // `findex-agent control <status|pause|resume|sync-now> [name]`
            let cmd = arg(1, "<status|pause|resume|sync-now>")?;
            let name = args
                .get(2)
                .cloned()
                .unwrap_or_else(|| default_control(Path::new(".")));
            println!("{}", findex_agent::ipc::send(&name, &cmd).await?);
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

/// Every `--transfer-deny <path>`, resolved like the paths it's compared with (links, letter
/// case on Windows); a folder that doesn't exist yet stays as written.
fn deny_list(args: &[String]) -> Vec<PathBuf> {
    values(args, "--transfer-deny")
        .into_iter()
        .map(|p| {
            std::fs::canonicalize(&p).unwrap_or_else(|e| {
                tracing::warn!(path = %p.display(), error = %e, "transfer-deny folder not found");
                p
            })
        })
        .collect()
}

/// Every `--exclude <path>` argument.
fn excludes(args: &[String]) -> Vec<PathBuf> {
    values(args, "--exclude")
}

/// The value after every occurrence of `flag`.
/// The first `flag <n>` as a number.
fn number(args: &[String], flag: &str) -> Option<u64> {
    values(args, flag).first()?.to_str()?.parse().ok()
}

fn values(args: &[String], flag: &str) -> Vec<PathBuf> {
    args.windows(2)
        .filter(|w| w[0] == flag)
        .map(|w| PathBuf::from(&w[1]))
        .collect()
}

/// The control channel's default name: the named pipe on Windows, a socket in the state folder
/// elsewhere.
fn default_control(state_dir: &Path) -> String {
    if cfg!(windows) {
        findex_agent::ipc::PIPE.to_owned()
    } else {
        state_dir
            .join("control.sock")
            .to_string_lossy()
            .into_owned()
    }
}
