<p align="center"><img src="assets/banner.svg" alt="findex agent" width="100%"></p>

<p align="center"><a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a> <img src="https://img.shields.io/badge/Rust-1.97-b7410e?logo=rust&logoColor=white" alt="Language"> <img src="https://img.shields.io/badge/status-alpha-orange" alt="Status: alpha"> <a href="https://findex-search.github.io"><img src="https://img.shields.io/badge/docs-findex-search.github.io-2563eb" alt="Docs"></a> <img src="https://img.shields.io/badge/AI--assisted-yes-8b5cf6" alt="AI-assisted"></p>

# findex agent

The findex Agent for Windows and Linux: Scans and Watches Volumes (USN journal on Windows, fanotify or inotify on Linux) and syncs Changes to a findex Server.

Part of **[findex](https://github.com/findex-search)**, a self-hosted, multi-device file search: Agents on Windows, Linux and Android report their files to one Server, which you search from a web UI, the CLI, AI assistants (MCP) or the Everything app (works with the Everything app by voidtools).

## Use

```sh
findex-agent enroll <state-dir> <code>           # code from `findex-server enroll`
findex-agent sync <state-dir> <folder> [--watch] # Windows: a volume such as C:\\ or any folder
findex-agent scan <folder> [--exclude <path>]…   # walk to stdout (pipe format) for a sync elsewhere
```

On Windows, `--watch` follows the USN change journal for whole NTFS volumes and for whole ReFS
volumes whose journal is active, so a running Agent sends changes within seconds and catches up
from its Cursor after a restart. Other filesystems (FAT32, exFAT, Btrfs through WinBtrfs), folders
inside a volume and roots with `--exclude` are Scanned by folder walk and Watched with
`ReadDirectoryChangesW`; they get a full Reconcile after each start, on an overflow and every 12
hours. ReFS and WinBtrfs walks use the filesystem's own file ids, so a rename is a move.

On Linux, `--watch` follows each Index Root live with the best method available, and logs which:
fanotify on the whole filesystem (needs `CAP_SYS_ADMIN`, kernel 5.9+), else inotify on every
folder (up to three quarters of `fs.inotify.max_user_watches`, at most 262144 per process; folders
beyond that are covered by a Reconcile every 6 hours), else a Reconcile every 6 hours only. A
queue overflow triggers a full Reconcile. On btrfs with fanotify, a restart re-lists only the
folders changed since the Cursor's generation (`BTRFS_IOC_TREE_SEARCH_V2`) instead of a full
Reconcile. Without `--watch`, Linux syncs on each run (schedule it, or use `--serve`).
Quiet Mode paces the Scan; `--active` drops the pacing.

## Build

```sh
cargo build --release                                   # Linux
cargo build --release --target x86_64-pc-windows-gnu    # Windows (cross)
```

## Docs

Architecture, glossary, threat model and operations: **https://findex-search.github.io**

> [!NOTE]
> **AI disclosure.** findex is written largely by AI coding agents (Claude, Codex) under the
> direction and review of a human maintainer. Every change goes through strict lints, tests and
> independent AI audits before release, but read the code and keep backups before you trust it
> with your data.

## License

MIT. See [LICENSE](LICENSE).
