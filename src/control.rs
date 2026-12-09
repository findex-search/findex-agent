//! Control of a running Agent by its UI (the Windows tray app): pause and resume background
//! syncing, sync now, and status. The connection loop ([`crate::sync`] while staying connected)
//! obeys it; the UI reaches it over the local control channel (`crate::ipc`, threat T18).

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use tokio::sync::Notify;

/// What the Agent is doing, as the UI shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Connecting to the Server.
    Connecting,
    /// Catching up or running a full Reconcile.
    Syncing,
    /// Connected and up to date (watching or serving).
    Idle,
    /// Waiting to reconnect after an error.
    Waiting,
    /// Background syncing is paused by the user.
    Paused,
}

impl Phase {
    /// Short word for the UI and the control channel.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Connecting => "connecting",
            Self::Syncing => "syncing",
            Self::Idle => "idle",
            Self::Waiting => "waiting",
            Self::Paused => "paused",
        }
    }
}

/// Shared between the connection loop and the control channel.
#[derive(Debug)]
pub struct Control {
    paused: AtomicBool,
    active_now: AtomicBool,
    transfers: AtomicUsize,
    phase: Mutex<(Phase, String)>,
    server: Mutex<String>,
    /// Why the battery rules hold background syncing (`crate::power`), if they do.
    held: Mutex<Option<String>>,
    /// Wakes the loop: pause, resume or "sync now".
    wake: Notify,
}

impl Default for Control {
    fn default() -> Self {
        Self {
            paused: AtomicBool::new(false),
            active_now: AtomicBool::new(false),
            transfers: AtomicUsize::new(0),
            phase: Mutex::new((Phase::Connecting, String::new())),
            server: Mutex::new(String::new()),
            held: Mutex::new(None),
            wake: Notify::new(),
        }
    }
}

impl Control {
    /// Pauses background syncing: the connection is dropped until [`Control::resume`].
    pub fn pause(&self) {
        self.paused.store(true, Ordering::SeqCst);
        self.wake.notify_waiters();
    }

    pub fn resume(&self) {
        self.paused.store(false, Ordering::SeqCst);
        self.wake.notify_waiters();
    }

    /// Reconnects at once and syncs in Active Mode (also resumes a paused Agent).
    pub fn sync_now(&self) {
        self.active_now.store(true, Ordering::SeqCst);
        self.resume();
    }

    #[must_use]
    pub fn paused(&self) -> bool {
        self.paused.load(Ordering::SeqCst)
    }

    /// Why the battery rules hold syncing, if they do.
    #[must_use]
    pub fn held(&self) -> Option<String> {
        self.held.lock().ok().and_then(|h| h.clone())
    }

    /// Holds (Some) or releases (None) background syncing for the battery rules.
    pub fn set_held(&self, why: Option<String>) {
        if let Ok(mut h) = self.held.lock() {
            *h = why;
        }
        self.wake.notify_waiters();
    }

    /// True while a sync or a Transfer is running (the UI holds off shutdown then).
    #[must_use]
    pub fn busy(&self) -> bool {
        self.transfers.load(Ordering::SeqCst) > 0 || self.phase().0 == Phase::Syncing
    }

    /// Phase and detail (the last error while waiting).
    #[must_use]
    pub fn phase(&self) -> (Phase, String) {
        self.phase
            .lock()
            .map_or((Phase::Connecting, String::new()), |p| p.clone())
    }

    #[must_use]
    pub fn transfers(&self) -> usize {
        self.transfers.load(Ordering::SeqCst)
    }

    pub(crate) fn set(&self, phase: Phase, detail: impl Into<String>) {
        if let Ok(mut p) = self.phase.lock() {
            *p = (phase, detail.into());
        }
    }

    /// The Server's sync URL (`wss://host/api/v1/sync`), so the UI can open the web UI.
    pub(crate) fn set_server(&self, url: &str) {
        if let Ok(mut s) = self.server.lock() {
            url.clone_into(&mut s);
        }
    }

    #[must_use]
    pub fn server(&self) -> String {
        self.server.lock().map(|s| s.clone()).unwrap_or_default()
    }

    pub(crate) fn set_transfers(&self, n: usize) {
        self.transfers.store(n, Ordering::SeqCst);
    }

    /// Takes the "sync now" request: the next connection runs in Active Mode.
    pub(crate) fn take_active(&self) -> bool {
        self.active_now.swap(false, Ordering::SeqCst)
    }

    /// Resolves on the next pause, resume or "sync now".
    pub(crate) async fn changed(&self) {
        self.wake.notified().await;
    }

    /// One line for the control channel: `phase=idle paused=false busy=false transfers=0 detail=…`.
    #[must_use]
    pub fn status_line(&self) -> String {
        let (phase, detail) = self.phase();
        format!(
            "phase={} paused={} held={} busy={} transfers={} server={} detail={}",
            phase.as_str(),
            self.paused(),
            self.held().is_some(),
            self.busy(),
            self.transfers(),
            self.server(),
            detail.replace('\n', " ")
        )
    }

    /// Runs one control command (`status`, `pause`, `resume`, `sync-now`); returns the reply.
    #[must_use]
    pub fn command(&self, cmd: &str) -> String {
        match cmd.trim() {
            "status" => {}
            "pause" => self.pause(),
            "resume" => self.resume(),
            "sync-now" => self.sync_now(),
            other => return format!("error unknown command {other:?}"),
        }
        format!("ok {}", self.status_line())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_change_state() {
        let c = Control::default();
        assert!(
            c.command("status")
                .starts_with("ok phase=connecting paused=false")
        );
        assert!(c.command("pause").contains("paused=true"));
        assert!(c.command("sync-now").contains("paused=false"));
        assert!(c.take_active());
        assert!(!c.take_active());
        c.set(Phase::Syncing, "");
        assert!(c.busy());
        c.set(Phase::Idle, "");
        c.set_transfers(1);
        assert!(c.busy());
        assert!(c.command("format c:").starts_with("error"));
        c.set_held(Some("on battery".into()));
        assert!(c.command("status").contains("held=true"));
    }
}
