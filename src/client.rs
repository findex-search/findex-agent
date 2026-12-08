//! One sync run: connect, verify the Server, Hello, announce the Volume, then send a full Scan as
//! a Reconcile in acknowledged Batches.

use std::path::Path;

use anyhow::Context as _;
use findex_proto::v1::{
    AgentMessage, Batch, Change, EntryRecord, HelloReply, NameEncoding, RawName, ReconcileBegin,
    ReconcileEnd, ServerMessage, VolumeAnnounce, agent_message, change, server_message,
};
use findex_sync::agent::{AgentIdentity, enroll, hello, verify_challenge};
use futures_util::{SinkExt as _, StreamExt as _};
use prost::Message as _;
use tokio_tungstenite::tungstenite::Message;

use crate::scan::{self, Mode, Scanned};
use crate::source::Source;
use crate::state::State;

type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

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
/// Connecting (TCP, TLS, WebSocket upgrade) and sending one frame.
const NET_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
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

async fn recv(ws: &mut Ws) -> anyhow::Result<server_message::Body> {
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

async fn send(ws: &mut Ws, body: agent_message::Body) -> anyhow::Result<()> {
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

/// Sends one Batch and waits for its ack.
async fn send_batch(
    ws: &mut Ws,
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
    send(ws, agent_message::Body::Batch(batch)).await?;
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
        match recv(ws).await? {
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
    ws: &mut Ws,
    volume_id: u64,
    seq: &mut u64,
    mut changes: Vec<Change>,
    cursor: Vec<u8>,
) -> anyhow::Result<()> {
    while changes.len() > BATCH_SIZE {
        let rest = changes.split_off(BATCH_SIZE);
        *seq += 1;
        send_batch(ws, volume_id, *seq, changes, Vec::new()).await?;
        changes = rest;
    }
    *seq += 1;
    send_batch(ws, volume_id, *seq, changes, cursor).await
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
    let server_message::Body::Challenge(challenge) = recv(&mut ws).await? else {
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
    send(&mut ws, body).await?;
    let server_message::Body::HelloReply(reply) = recv(&mut ws).await? else {
        anyhow::bail!("expected a hello reply");
    };
    state.set_session_token(&reply.next_session_token)?;
    Ok((ws, reply))
}

/// Full Scan sent as one Reconcile. Returns the Entry count and the Cursor taken *before* the
/// Scan, so the Watch also sees everything that changed while it ran.
async fn reconcile(
    ws: &mut Ws,
    root: &Path,
    source: &mut Source,
    mode: Mode,
    volume_id: u64,
    seq: &mut u64,
) -> anyhow::Result<(u64, Vec<u8>)> {
    let epoch = u64::try_from(now_ns()).unwrap_or(1);
    send(
        ws,
        agent_message::Body::ReconcileBegin(ReconcileBegin {
            volume_id,
            epoch,
            scope_local_id: 0,
        }),
    )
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
                    .context("sync task stopped")?;
            }
            Ok(())
        })?;
        if !buf.is_empty() {
            tx.blocking_send(buf).context("sync task stopped")?;
        }
        anyhow::Ok(out)
    });
    while let Some(records) = rx.recv().await {
        let changes = records
            .into_iter()
            .map(|r| Change {
                kind: Some(change::Kind::Upsert(r)),
            })
            .collect();
        *seq += 1;
        send_batch(ws, volume_id, *seq, changes, Vec::new()).await?;
    }
    let scanned = scan_task.await??;
    if scanned.skipped > 0 {
        tracing::warn!(
            skipped = scanned.skipped,
            "some folders couldn't be read; Entries the Scan didn't see are kept"
        );
    }
    send(
        ws,
        agent_message::Body::ReconcileEnd(ReconcileEnd {
            volume_id,
            epoch,
            complete: scanned.skipped == 0,
        }),
    )
    .await?;
    let Scanned { count, cursor, .. } = scanned;
    if !cursor.is_empty() {
        // Record where the journal stood before the Scan, so the Watch resumes from there.
        send_changes(ws, volume_id, seq, Vec::new(), cursor.clone()).await?;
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

/// Syncs `root`: catches up from the Server's Cursor when the Change Source can (NTFS journal),
/// otherwise runs a full Reconcile. With `watch`, keeps following the journal afterwards.
///
/// # Errors
/// Connection, handshake, Scan or protocol errors.
pub(crate) async fn sync_root(
    state: &State,
    root: &Path,
    mut source: Source,
    mode: Mode,
    watch: bool,
) -> anyhow::Result<u64> {
    let url = state.server_url()?;
    let volume_id = source.volume_id(root)?;
    let (mut ws, reply) = handshake(state, &url, None).await?;
    // Windows canonical paths carry a `\\?\` prefix; users never see it, so neither should paths.
    let shown = root.to_string_lossy();
    let shown = shown.strip_prefix(r"\\?\").unwrap_or(&shown);
    let mount = std::path::Path::new(shown)
        .parent()
        .map_or_else(|| shown.to_owned(), |p| p.to_string_lossy().into_owned());
    send(
        &mut ws,
        agent_message::Body::VolumeAnnounce(VolumeAnnounce {
            volume_id,
            mount_point: Some(RawName {
                bytes: mount.into_bytes(),
                encoding: NameEncoding::Utf8.into(),
            }),
            index_roots: vec![RawName {
                bytes: root.to_string_lossy().as_bytes().to_vec(),
                encoding: NameEncoding::Utf8.into(),
            }],
            ..VolumeAnnounce::default()
        }),
    )
    .await?;
    let resume = reply.volumes.iter().find(|v| v.volume_id == volume_id);
    let mut seq = resume.map_or(0, |v| v.last_seq);
    let mut cursor = resume.map(|v| v.cursor.clone()).unwrap_or_default();

    let started = std::time::Instant::now();
    let journal = if source.is_local() {
        changes_since(root, cursor.clone()).await?
    } else {
        None
    };
    let mut synced = match journal {
        Some((changes, next)) if !cursor.is_empty() => {
            tracing::info!(
                changes = changes.len(),
                read_secs = started.elapsed().as_secs(),
                "resumed from the server's cursor"
            );
            let n = changes.len() as u64;
            send_changes(&mut ws, volume_id, &mut seq, changes, next.clone()).await?;
            cursor = next;
            n
        }
        _ => {
            let (n, next) =
                reconcile(&mut ws, root, &mut source, mode, volume_id, &mut seq).await?;
            cursor = next;
            n
        }
    };

    if watch {
        // Quiet Mode batches a minute of changes per send: C:\ always has background churn.
        let interval = std::time::Duration::from_secs(if mode == Mode::Active { 1 } else { 60 });
        let mut last_gap: Option<std::time::Instant> = None;
        let mut gap_pause = GAP_PAUSE;
        let mut summary = (std::time::Instant::now(), 0u64);
        loop {
            tokio::time::sleep(interval).await;
            if summary.0.elapsed() >= std::time::Duration::from_secs(3600) {
                tracing::info!(
                    changes = summary.1,
                    total = synced,
                    "changes sent in the last hour"
                );
                summary = (std::time::Instant::now(), 0);
            }
            if let Some((changes, next)) = changes_since(root, cursor.clone()).await? {
                if changes.is_empty() {
                    // Keeps the connection alive through proxies and notices a dead one.
                    tokio::time::timeout(NET_TIMEOUT, ws.send(Message::Ping(Vec::new().into())))
                        .await
                        .context("ping timed out")??;
                } else {
                    synced += changes.len() as u64;
                    summary.1 += changes.len() as u64;
                    tracing::debug!(changes = changes.len(), total = synced, "journal changes");
                    send_changes(&mut ws, volume_id, &mut seq, changes, next.clone()).await?;
                }
                cursor = next;
            } else {
                // Repeated gaps (journal wrapping during heavy churn) must not chain full Scans.
                if let Some(at) = last_gap {
                    let wait = gap_pause.saturating_sub(at.elapsed());
                    if !wait.is_zero() {
                        tracing::warn!(
                            wait_secs = wait.as_secs(),
                            "journal gap again: waiting before the next full Reconcile"
                        );
                        tokio::time::sleep(wait).await;
                    }
                    gap_pause = (gap_pause * 2).min(GAP_PAUSE_MAX);
                }
                last_gap = Some(std::time::Instant::now());
                tracing::warn!("journal gap: running a full Reconcile");
                let (n, next) =
                    reconcile(&mut ws, root, &mut source, mode, volume_id, &mut seq).await?;
                synced += n;
                tracing::info!(entries = n, total = synced, "reconciled after a gap");
                cursor = next;
            }
        }
    }
    ws.close(None).await.ok();
    Ok(synced)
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
