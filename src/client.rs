//! One sync run: connect, verify the Server, Hello, announce the Volume, then send a full Scan as
//! a Reconcile in acknowledged Batches.

use std::path::{Path, PathBuf};

use anyhow::Context as _;
use findex_proto::v1::{
    AgentMessage, Batch, Change, EntryRecord, HelloReply, NameEncoding, RawName, ReconcileBegin,
    ReconcileEnd, ServerMessage, VolumeAnnounce, agent_message, change, server_message,
};
use findex_sync::agent::{AgentIdentity, enroll, hello, verify_challenge};
use futures_util::{SinkExt as _, StreamExt as _};
use prost::Message as _;
use tokio_tungstenite::tungstenite::Message;

use crate::conn::{Conn, NET_TIMEOUT, Ws};
use crate::scan::{self, Mode, Scanned};
use crate::serve::Serve;
use crate::source::Source;
use crate::state::State;

const BATCH_SIZE: usize = 5_000;

fn now_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_nanos()).ok())
        .unwrap_or(0)
}

/// A Server that stops answering must not hang a background Agent forever.
const RECV_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);
/// Shortest time between two full Reconciles after journal gaps (doubles while gaps repeat).
const GAP_PAUSE: std::time::Duration = std::time::Duration::from_hours(1);
/// Longest pause between gap Reconciles.
const GAP_PAUSE_MAX: std::time::Duration = std::time::Duration::from_hours(8);

/// A refusal retrying can't fix (revoked Device, wrong Server key, stale token): the Agent
/// stops instead of hammering the Server.
#[derive(Debug)]
pub struct Fatal(pub(crate) String);

impl std::fmt::Display for Fatal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Fatal {}

/// The session side of a Reconcile went away while the Scan was handing over a Batch.
#[derive(Debug)]
struct ScanSendFailed;

impl std::fmt::Display for ScanSendFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("sync task stopped")
    }
}

impl std::error::Error for ScanSendFailed {}

/// A Scan that couldn't read its Index Root at all. The Reconcile was closed as incomplete, so
/// the session can go on with the other roots.
#[derive(Debug)]
struct ScanFailed(String);

impl std::fmt::Display for ScanFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ScanFailed {}

async fn recv_raw(ws: &mut Ws) -> anyhow::Result<server_message::Body> {
    loop {
        let frame = tokio::time::timeout(RECV_TIMEOUT, ws.next())
            .await
            .context("server did not answer within 120 s")?;
        match frame.context("server closed the connection")?? {
            Message::Binary(b) => {
                if let Some(body) = ServerMessage::decode(b.as_ref())?.body {
                    if let server_message::Body::Error(e) = &body
                        && e.fatal
                    {
                        return Err(
                            Fatal(format!("server refused the session: {}", e.message)).into()
                        );
                    }
                    return Ok(body);
                }
            }
            Message::Close(_) => anyhow::bail!("server closed the connection"),
            _ => {}
        }
    }
}

/// Sends during the handshake, before the Session is split into tasks.
async fn send_raw(ws: &mut Ws, body: agent_message::Body) -> anyhow::Result<()> {
    let m = AgentMessage {
        body: Some(body),
        stream: 0,
    };
    tokio::time::timeout(
        NET_TIMEOUT,
        ws.send(Message::Binary(m.encode_to_vec().into())),
    )
    .await
    .context("sending to the server timed out")??;
    Ok(())
}

/// The next message for the sync code, within the answer timeout.
async fn recv(conn: &mut Conn) -> anyhow::Result<server_message::Body> {
    let body = tokio::time::timeout(RECV_TIMEOUT, conn.next())
        .await
        .context("server did not answer within 120 s")?
        .context("server closed the connection")?;
    if let server_message::Body::Error(e) = &body
        && e.fatal
    {
        return Err(Fatal(format!("server refused the session: {}", e.message)).into());
    }
    Ok(body)
}

/// Sends one Batch and waits for its ack.
async fn send_batch(
    conn: &mut Conn,
    volume_id: u64,
    seq: u64,
    changes: Vec<Change>,
    cursor: Vec<u8>,
) -> anyhow::Result<()> {
    let batch = Batch {
        volume_id,
        seq,
        changes,
        cursor,
        agent_time_ns: now_ns(),
    };
    let count = batch.changes.len();
    let started = std::time::Instant::now();
    conn.send(agent_message::Body::Batch(batch)).await?;
    let slow = || {
        let took = started.elapsed();
        if took > std::time::Duration::from_secs(5) {
            tracing::warn!(
                seq,
                changes = count,
                secs = took.as_secs(),
                "slow batch acknowledgement"
            );
        }
    };
    loop {
        match recv(conn).await? {
            server_message::Body::BatchAck(a) if a.volume_id == volume_id && a.seq == seq => {
                slow();
                return Ok(());
            }
            server_message::Body::ReconcileRequest(_) => {
                anyhow::bail!("server reported a sequence gap")
            }
            _ => {}
        }
    }
}

/// Sends `changes` in Batches of at most `BATCH_SIZE`, the last one carrying `cursor`.
async fn send_changes(
    conn: &mut Conn,
    volume_id: u64,
    seq: &mut u64,
    mut changes: Vec<Change>,
    cursor: Vec<u8>,
) -> anyhow::Result<()> {
    while changes.len() > BATCH_SIZE {
        let rest = changes.split_off(BATCH_SIZE);
        *seq += 1;
        send_batch(conn, volume_id, *seq, changes, Vec::new()).await?;
        changes = rest;
    }
    *seq += 1;
    send_batch(conn, volume_id, *seq, changes, cursor).await
}

/// Connects, verifies the Server against the pinned key and completes the Hello.
/// With `enroll_secret`, registers this Device using a one-time Enrollment code instead of a Hello.
async fn handshake(
    state: &State,
    url: &str,
    enroll_secret: Option<&str>,
) -> anyhow::Result<(Ws, HelloReply)> {
    let device_key = state.device_key()?;
    let install_nonce = state.install_nonce()?;
    let pinned = state.server_key()?;
    let (mut ws, _) = tokio::time::timeout(NET_TIMEOUT, tokio_tungstenite::connect_async(url))
        .await
        .with_context(|| format!("connect {url}: timed out"))?
        .with_context(|| format!("connect {url}"))?;
    let server_message::Body::Challenge(challenge) = recv_raw(&mut ws).await? else {
        anyhow::bail!("expected a challenge");
    };
    if !verify_challenge(&pinned, &challenge) {
        return Err(Fatal("server identity does not match the pinned key".into()).into());
    }
    let id = AgentIdentity {
        device_key: &device_key,
        install_nonce: &install_nonce,
        agent_version: env!("CARGO_PKG_VERSION"),
        platform: std::env::consts::OS,
    };
    let body = match enroll_secret {
        Some(secret) => agent_message::Body::Enroll(enroll(&id, &challenge, secret, now_ns())),
        None => {
            agent_message::Body::Hello(hello(&id, &challenge, &state.session_token()?, now_ns()))
        }
    };
    send_raw(&mut ws, body).await?;
    let server_message::Body::HelloReply(reply) = recv_raw(&mut ws).await? else {
        anyhow::bail!("expected a hello reply");
    };
    state.set_session_token(&reply.next_session_token)?;
    Ok((ws, reply))
}

/// Full Scan sent as one Reconcile. Returns the Entry count and the Cursor taken *before* the
/// Scan, so the Watch also sees everything that changed while it ran.
/// How long a Reconcile may go without sending before it pings the Server.
const SCAN_KEEPALIVE: std::time::Duration = std::time::Duration::from_secs(60);

async fn reconcile(
    conn: &mut Conn,
    root: &Path,
    source: &mut Source,
    mode: Mode,
    volume_id: u64,
    seq: &mut u64,
) -> anyhow::Result<(u64, Vec<u8>)> {
    let epoch = u64::try_from(now_ns()).unwrap_or(1);
    conn.send(agent_message::Body::ReconcileBegin(ReconcileBegin {
        volume_id,
        epoch,
        scope_local_id: 0,
    }))
    .await?;
    // The Scan runs on its own thread and hands over full Batches through a bounded channel.
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<EntryRecord>>(4);
    let root_owned = root.to_path_buf();
    let walk = source.take_walk()?;
    let scan_task = tokio::task::spawn_blocking(move || {
        let mut buf = Vec::with_capacity(BATCH_SIZE);
        let out = walk.run(&root_owned, mode, |rec| {
            buf.push(rec);
            if buf.len() == BATCH_SIZE {
                tx.blocking_send(std::mem::take(&mut buf))
                    .map_err(|_| ScanSendFailed)?;
            }
            Ok(())
        })?;
        if !buf.is_empty() {
            tx.blocking_send(buf).map_err(|_| ScanSendFailed)?;
        }
        anyhow::Ok(out)
    });
    loop {
        // A slow walk (a paced or throttled Scan of a large non-NTFS volume) may take minutes per
        // Batch: ping meanwhile, or the Server drops the silent session (180 s).
        let records = match tokio::time::timeout(SCAN_KEEPALIVE, rx.recv()).await {
            Ok(Some(r)) => r,
            Ok(None) => break,
            Err(_) => {
                conn.ping().await?;
                continue;
            }
        };
        let changes = records
            .into_iter()
            .map(|r| Change {
                kind: Some(change::Kind::Upsert(r)),
            })
            .collect();
        *seq += 1;
        send_batch(conn, volume_id, *seq, changes, Vec::new()).await?;
    }
    let scanned = match scan_task.await? {
        Ok(s) => s,
        Err(e) if e.downcast_ref::<ScanSendFailed>().is_none() => {
            // The root itself is unreadable: close the Reconcile as incomplete (the Server keeps
            // what it has) and let the caller skip this root.
            conn.send(agent_message::Body::ReconcileEnd(ReconcileEnd {
                volume_id,
                epoch,
                complete: false,
            }))
            .await?;
            return Err(ScanFailed(format!("{}: {e:#}", root.display())).into());
        }
        Err(e) => return Err(e),
    };
    if scanned.skipped > 0 {
        tracing::warn!(
            skipped = scanned.skipped,
            "some folders couldn't be read; Entries the Scan didn't see are kept"
        );
    }
    conn.send(agent_message::Body::ReconcileEnd(ReconcileEnd {
        volume_id,
        epoch,
        complete: scanned.skipped == 0,
    }))
    .await?;
    let Scanned { count, cursor, .. } = scanned;
    if !cursor.is_empty() {
        // Record where the journal stood before the Scan, so the Watch resumes from there.
        send_changes(conn, volume_id, seq, Vec::new(), cursor.clone()).await?;
    }
    Ok((count, cursor))
}

async fn changes_since(
    root: &Path,
    cursor: Vec<u8>,
) -> anyhow::Result<Option<(Vec<Change>, Vec<u8>)>> {
    let root = root.to_path_buf();
    tokio::task::spawn_blocking(move || scan::read_changes(&root, &cursor)).await?
}

/// One Index Root's place in a session: its Volume and how far the Server has it.
struct Root {
    path: PathBuf,
    volume_id: u64,
    seq: u64,
    cursor: Vec<u8>,
    /// The last journal gap, and how long to wait before another full Reconcile after one.
    last_gap: Option<std::time::Instant>,
    gap_pause: std::time::Duration,
}

/// How often a long Session reports Volume Properties and Disks again: free space and SMART
/// data would otherwise stay as old as the connection.
const REPORT_EVERY: std::time::Duration = std::time::Duration::from_hours(6);

/// Reports every physical disk of this Device; nothing where the platform doesn't show them.
async fn announce_disks(conn: &Conn, vols: &[Root]) -> anyhow::Result<()> {
    let roots: Vec<(PathBuf, u64)> = vols.iter().map(|r| (r.path.clone(), r.volume_id)).collect();
    let disks = tokio::task::spawn_blocking(move || crate::disk::all(&roots)).await?;
    if !disks.is_empty() {
        conn.send(agent_message::Body::Disks(
            findex_proto::v1::DisksAnnounce { disks },
        ))
        .await?;
    }
    Ok(())
}

/// Announces `root`'s Volume with its Volume Properties.
async fn announce(conn: &Conn, root: &Path, volume_id: u64) -> anyhow::Result<()> {
    // Windows canonical paths carry a `\\?\` prefix; users never see it, so neither should paths.
    let shown = root.to_string_lossy();
    let shown = shown.strip_prefix(r"\\?\").unwrap_or(&shown);
    let mount = std::path::Path::new(shown)
        .parent()
        .map_or_else(|| shown.to_owned(), |p| p.to_string_lossy().into_owned());
    let (props, filesystem) = {
        let root = root.to_path_buf();
        tokio::task::spawn_blocking(move || crate::disk::info(&root)).await?
    };
    conn.send(agent_message::Body::VolumeAnnounce(VolumeAnnounce {
        volume_id,
        mount_point: Some(RawName {
            bytes: mount.into_bytes(),
            encoding: NameEncoding::Utf8.into(),
        }),
        index_roots: vec![RawName {
            bytes: root.to_string_lossy().as_bytes().to_vec(),
            encoding: NameEncoding::Utf8.into(),
        }],
        volume_path: volume_path(root),
        filesystem,
        properties: props.into_map(),
        ..VolumeAnnounce::default()
    }))
    .await
}

/// Where the Server left off with the Volume of `root`.
fn resume(reply: &HelloReply, root: &Path, volume_id: u64) -> Root {
    let resume = reply.volumes.iter().find(|v| v.volume_id == volume_id);
    Root {
        path: root.to_path_buf(),
        volume_id,
        seq: resume.map_or(0, |v| v.last_seq),
        cursor: resume.map(|v| v.cursor.clone()).unwrap_or_default(),
        last_gap: None,
        gap_pause: GAP_PAUSE,
    }
}

/// Brings one Index Root up to date: from the Server's Cursor when the Change Source can (NTFS
/// journal), otherwise with a full Reconcile. Returns the Entries sent.
async fn catch_up(
    conn: &mut Conn,
    r: &mut Root,
    source: &mut Source,
    mode: Mode,
) -> anyhow::Result<u64> {
    let started = std::time::Instant::now();
    let journal = if source.is_local() {
        changes_since(&r.path, r.cursor.clone()).await?
    } else {
        None
    };
    Ok(match journal {
        Some((changes, next)) if !r.cursor.is_empty() => {
            tracing::info!(
                root = %r.path.display(),
                changes = changes.len(),
                read_secs = started.elapsed().as_secs(),
                "resumed from the server's cursor"
            );
            let n = changes.len() as u64;
            send_changes(conn, r.volume_id, &mut r.seq, changes, next.clone()).await?;
            r.cursor = next;
            n
        }
        _ => {
            let (n, next) = reconcile(conn, &r.path, source, mode, r.volume_id, &mut r.seq).await?;
            r.cursor = next;
            n
        }
    })
}

/// Syncs every Index Root in `roots` over one session (one Volume each). With `watch`, keeps
/// following each journal afterwards; with `serve.resync`, stays connected and reconciles them
/// all that often. While connected it serves Transfers inside the roots as `serve` allows.
///
/// # Errors
/// Connection, handshake, Scan or protocol errors; a piped `source` with more than one root.
pub(crate) async fn sync_root(
    state: &State,
    roots: &[PathBuf],
    mut source: Source,
    mode: Mode,
    watch: bool,
    serve: &Serve,
) -> anyhow::Result<u64> {
    anyhow::ensure!(!roots.is_empty(), "no index root");
    anyhow::ensure!(
        source.is_local() || roots.len() == 1,
        "a piped scan covers one index root"
    );
    let url = state.server_url()?;
    let mut found: Vec<(PathBuf, u64)> = Vec::with_capacity(roots.len());
    for root in roots {
        // A root that's gone (an unplugged disk) is skipped; the others still sync.
        let id = match source.volume_id(root) {
            Ok(id) => id,
            Err(e) if roots.len() > 1 => {
                tracing::warn!(root = %root.display(), error = format!("{e:#}"), "index root unavailable; skipped");
                continue;
            }
            Err(e) => return Err(e),
        };
        // Two roots on one Volume would share its Batch sequence, and each one's Reconcile
        // would delete the other's Entries.
        if let Some((other, _)) = found.iter().find(|(_, x)| *x == id) {
            anyhow::bail!(
                "{} and {} are on the same volume; index their common folder instead",
                other.display(),
                root.display()
            );
        }
        found.push((root.clone(), id));
    }
    anyhow::ensure!(!found.is_empty(), "none of the index roots is available");
    let (ws, reply) = handshake(state, &url, None).await?;
    let mut conn = Conn::start(
        ws,
        serve.clone(),
        found.iter().map(|(r, _)| r.clone()).collect(),
    );
    let mut vols = Vec::with_capacity(found.len());
    for (root, id) in &found {
        announce(&conn, root, *id).await?;
        vols.push(resume(&reply, root, *id));
    }
    announce_disks(&conn, &vols).await?;
    let mut last_report = std::time::Instant::now();

    let control = serve.control.clone();
    let phase = |p: crate::control::Phase| {
        if let Some(c) = &control {
            c.set(p, "");
        }
    };
    phase(crate::control::Phase::Syncing);
    let mut synced = 0;
    let several = vols.len() > 1;
    let mut i = 0;
    while i < vols.len() {
        match catch_up(&mut conn, &mut vols[i], &mut source, mode).await {
            Ok(n) => {
                synced += n;
                i += 1;
            }
            // One unreadable root (a volume in a bad state) mustn't keep the others from syncing.
            Err(e) if several && e.downcast_ref::<ScanFailed>().is_some() => {
                tracing::warn!(
                    error = format!("{e:#}"),
                    "index root unreadable; skipped until the next session"
                );
                vols.remove(i);
            }
            Err(e) => return Err(e),
        }
    }

    phase(crate::control::Phase::Idle);
    if watch || serve.resync.is_some() {
        // Quiet Mode batches a minute of changes per send: C:\ always has background churn.
        let interval = std::time::Duration::from_secs(if mode == Mode::Active { 1 } else { 60 });
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tick.tick().await;
        let mut summary = (std::time::Instant::now(), 0u64);
        let mut last_sync = std::time::Instant::now();
        loop {
            tokio::select! {
                m = conn.next() => match m {
                    Some(server_message::Body::Error(e)) if e.fatal => {
                        return Err(Fatal(format!("server refused the session: {}", e.message)).into());
                    }
                    Some(_) => {}
                    None => anyhow::bail!("server closed the connection"),
                },
                _ = tick.tick() => {
                    if last_report.elapsed() >= REPORT_EVERY {
                        for r in &vols {
                            announce(&conn, &r.path, r.volume_id).await?;
                        }
                        announce_disks(&conn, &vols).await?;
                        last_report = std::time::Instant::now();
                    }
                    if !watch {
                        if serve.resync.is_some_and(|every| last_sync.elapsed() >= every) {
                            phase(crate::control::Phase::Syncing);
                            synced = 0;
                            for r in &mut vols {
                                let (n, _) = reconcile(&mut conn, &r.path, &mut source, mode, r.volume_id, &mut r.seq).await?;
                                tracing::info!(root = %r.path.display(), entries = n, "reconciled");
                                synced += n;
                            }
                            phase(crate::control::Phase::Idle);
                            last_sync = std::time::Instant::now();
                        } else {
                            conn.ping().await?;
                        }
                        continue;
                    }
                    if summary.0.elapsed() >= std::time::Duration::from_secs(3600) {
                        tracing::info!(
                            changes = summary.1,
                            total = synced,
                            "changes sent in the last hour"
                        );
                        summary = (std::time::Instant::now(), 0);
                    }
                    let mut sent = false;
                    for r in &mut vols {
                        if let Some((changes, next)) = changes_since(&r.path, r.cursor.clone()).await? {
                            if !changes.is_empty() {
                                sent = true;
                                synced += changes.len() as u64;
                                summary.1 += changes.len() as u64;
                                tracing::debug!(changes = changes.len(), total = synced, "journal changes");
                                send_changes(&mut conn, r.volume_id, &mut r.seq, changes, next.clone()).await?;
                            }
                            r.cursor = next;
                        } else {
                            sent = true;
                            // Repeated gaps (journal wrapping during heavy churn) must not chain full
                            // Scans. The wait is this root's alone: other roots keep following.
                            if let Some(at) = r.last_gap {
                                if at.elapsed() < r.gap_pause {
                                    continue;
                                }
                                r.gap_pause = (r.gap_pause * 2).min(GAP_PAUSE_MAX);
                                tracing::warn!(root = %r.path.display(), next_wait_secs = r.gap_pause.as_secs(), "journal gap again");
                            }
                            r.last_gap = Some(std::time::Instant::now());
                            tracing::warn!(root = %r.path.display(), "journal gap: running a full Reconcile");
                            let (n, next) =
                                reconcile(&mut conn, &r.path, &mut source, mode, r.volume_id, &mut r.seq).await?;
                            synced += n;
                            tracing::info!(entries = n, total = synced, "reconciled after a gap");
                            r.cursor = next;
                        }
                    }
                    if !sent {
                        conn.ping().await?;
                    }
                }
            }
        }
    }
    conn.close().await;
    Ok(synced)
}

/// The Windows volume GUID path of the Volume `root` is the top of; empty elsewhere, and when
/// `root` is a folder inside a Volume (its paths wouldn't start at the Volume's top).
fn volume_path(root: &Path) -> String {
    #[cfg(windows)]
    {
        crate::ntfs::volume_guid_path(root).unwrap_or_default()
    }
    #[cfg(not(windows))]
    {
        let _ = root;
        String::new()
    }
}

/// Enrolls this Device with a one-time code `findex1|<ws-url>|<server-key-hex>|<secret>`: pins the
/// Server Identity Key and URL from the code, then registers the Device Credential.
///
/// # Errors
/// Malformed code, connection errors, or a refused (used/expired) code.
pub(crate) async fn enroll_device(state: &State, code: &str) -> anyhow::Result<()> {
    let parts: Vec<&str> = code.trim().split('|').collect();
    let ["findex1", url, key, secret] = parts.as_slice() else {
        anyhow::bail!("not a findex enrollment code (expected findex1|<url>|<key>|<secret>)");
    };
    state.pin_server_key(&crate::state::unhex(key)?)?;
    state.set_server_url(url)?;
    let (mut ws, _) = handshake(state, url, Some(secret)).await?;
    ws.close(None).await.ok();
    Ok(())
}

/// Stays connected without syncing, so the Server shows this Device `online` (and can send it
/// Transfer requests when `serve` allows them). Ends on errors; the caller decides to retry.
///
/// # Errors
/// Connection, handshake or protocol errors, and [`Fatal`] refusals.
pub(crate) async fn stay_online(
    state: &State,
    serve: &Serve,
    roots: &[PathBuf],
    push: Option<&str>,
) -> anyhow::Result<()> {
    let url = state.server_url()?;
    let (mut ws, _reply) = handshake(state, &url, None).await?;
    if let Some(endpoint) = push {
        send_raw(
            &mut ws,
            agent_message::Body::PushEndpoint(findex_proto::v1::PushEndpoint {
                url: endpoint.to_owned(),
            }),
        )
        .await?;
    }
    let mut conn = Conn::start(ws, serve.clone(), roots.to_vec());
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
    tick.tick().await;
    loop {
        tokio::select! {
            m = conn.next() => match m {
                Some(server_message::Body::Error(e)) if e.fatal => {
                    return Err(Fatal(format!("server refused the session: {}", e.message)).into());
                }
                Some(_) => {}
                None => anyhow::bail!("server closed the connection"),
            },
            _ = tick.tick() => conn.ping().await?,
        }
    }
}

/// Connects, authenticates and hangs up: tells the Server this Device is reachable (its "last
/// seen" moves) without syncing. Phones do this every few minutes instead of staying connected.
///
/// # Errors
/// Connection or handshake errors, refusals.
pub(crate) async fn check_in(state: &State, push: Option<&str>) -> anyhow::Result<()> {
    let url = state.server_url()?;
    let (mut ws, _reply) = handshake(state, &url, None).await?;
    if let Some(endpoint) = push {
        send_raw(
            &mut ws,
            agent_message::Body::PushEndpoint(findex_proto::v1::PushEndpoint {
                url: endpoint.to_owned(),
            }),
        )
        .await?;
    }
    ws.close(None).await.ok();
    Ok(())
}
