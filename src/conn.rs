//! One Session after the handshake, split into tasks so Transfers flow while a sync waits for
//! Batch acks: a reader sorts the Server's messages (Transfer messages to the Transfer task,
//! everything else to the sync code), and a writer sends control messages and Batches before
//! queued Transfer data (stream-0 priority, sync.proto).

use std::path::PathBuf;

use anyhow::Context as _;
use findex_proto::v1::{AgentMessage, ServerMessage, agent_message, server_message};
use futures_util::{SinkExt as _, StreamExt as _};
use prost::Message as _;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;

use crate::serve::{Serve, Transfers};

pub(crate) type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// Connecting (TCP, TLS, WebSocket upgrade) and sending one frame.
pub(crate) const NET_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// What the writer sends.
enum Out {
    // Boxed: an AgentMessage is large (Volume announcements carry disk details).
    Message(Box<AgentMessage>),
    Ping,
    Close,
}

/// A running Session.
pub(crate) struct Conn {
    control: mpsc::Sender<Out>,
    inbox: mpsc::Receiver<server_message::Body>,
    writer: tokio::task::JoinHandle<anyhow::Result<()>>,
}

impl Conn {
    /// Starts the reader, writer and Transfer tasks on `ws`; Transfers follow `serve` inside `roots`.
    pub(crate) fn start(ws: Ws, serve: Serve, roots: Vec<PathBuf>) -> Self {
        let (sink, mut stream) = ws.split();
        let (control, control_rx) = mpsc::channel::<Out>(16);
        let (data, data_rx) = mpsc::channel::<Out>(4);
        let (inbox_tx, inbox) = mpsc::channel::<server_message::Body>(16);
        let (transfer_tx, transfer_rx) = mpsc::channel::<server_message::Body>(16);
        let writer = tokio::spawn(write(sink, control_rx, data_rx));
        tokio::spawn(transfers(transfer_rx, data, serve, roots));
        tokio::spawn(async move {
            while let Some(Ok(frame)) = stream.next().await {
                let Message::Binary(b) = frame else {
                    if matches!(frame, Message::Close(_)) {
                        break;
                    }
                    continue;
                };
                let Ok(ServerMessage {
                    body: Some(body), ..
                }) = ServerMessage::decode(b.as_ref())
                else {
                    continue;
                };
                let to = match body {
                    server_message::Body::TransferRequest(_)
                    | server_message::Body::ThumbnailRequest(_)
                    | server_message::Body::TransferWindow(_)
                    | server_message::Body::TransferCancel(_) => &transfer_tx,
                    _ => &inbox_tx,
                };
                if to.send(body).await.is_err() {
                    break;
                }
            }
        });
        Self {
            control,
            inbox,
            writer,
        }
    }

    /// Sends a control message or Batch (stream 0).
    pub(crate) async fn send(&self, body: agent_message::Body) -> anyhow::Result<()> {
        let m = AgentMessage {
            body: Some(body),
            stream: 0,
        };
        tokio::time::timeout(NET_TIMEOUT, self.control.send(Out::Message(Box::new(m))))
            .await
            .context("sending to the server timed out")?
            .map_err(|_| anyhow::anyhow!("the connection to the server is gone"))
    }

    /// The next message for the sync code; `None` when the Server closed the connection.
    pub(crate) async fn next(&mut self) -> Option<server_message::Body> {
        self.inbox.recv().await
    }

    /// Keeps the connection alive through proxies and notices a dead one.
    pub(crate) async fn ping(&self) -> anyhow::Result<()> {
        self.control
            .send(Out::Ping)
            .await
            .map_err(|_| anyhow::anyhow!("the connection to the server is gone"))
    }

    /// Closes the connection after everything queued is sent.
    pub(crate) async fn close(self) {
        let _ = self.control.send(Out::Close).await;
        drop(self.control);
        let _ = tokio::time::timeout(NET_TIMEOUT, self.writer).await;
    }
}

/// Writes queued messages, control before Transfer data. Ends on a write error or `Close`.
async fn write(
    mut sink: futures_util::stream::SplitSink<Ws, Message>,
    mut control: mpsc::Receiver<Out>,
    mut data: mpsc::Receiver<Out>,
) -> anyhow::Result<()> {
    loop {
        let next = tokio::select! {
            biased;
            m = control.recv() => m,
            m = data.recv() => m,
        };
        let frame = match next {
            Some(Out::Message(m)) => Message::Binary(m.encode_to_vec().into()),
            Some(Out::Ping) => Message::Ping(Vec::new().into()),
            Some(Out::Close) | None => {
                let _ = sink.send(Message::Close(None)).await;
                return Ok(());
            }
        };
        tokio::time::timeout(NET_TIMEOUT, sink.send(frame))
            .await
            .context("sending to the server timed out")??;
    }
}

/// Serves Transfers: handles the Server's Transfer messages and sends chunks as the window allows.
async fn transfers(
    mut rx: mpsc::Receiver<server_message::Body>,
    out: mpsc::Sender<Out>,
    serve: Serve,
    roots: Vec<PathBuf>,
) {
    // No `select!` here: a chunk read must never be cancelled half-way (it holds the File).
    let mut t = Transfers::default();
    loop {
        let reply = match rx.try_recv() {
            Ok(body) => t.handle(body, &serve, &roots).await,
            Err(mpsc::error::TryRecvError::Disconnected) => return,
            Err(mpsc::error::TryRecvError::Empty) if t.ready() => t.pump().await,
            Err(mpsc::error::TryRecvError::Empty) => match rx.recv().await {
                Some(body) => t.handle(body, &serve, &roots).await,
                None => return,
            },
        };
        if let Some(c) = &serve.control {
            c.set_transfers(t.count());
        }
        if let Some((stream, body)) = reply {
            let m = AgentMessage {
                body: Some(body),
                stream,
            };
            if out.send(Out::Message(Box::new(m))).await.is_err() {
                return;
            }
        }
    }
}
