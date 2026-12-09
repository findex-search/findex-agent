//! The local control channel between the Agent and its UI (threat T18): one text command per
//! connection (`status`, `pause`, `resume`, `sync-now`), answered with one line.
//!
//! - Windows: the named pipe `\\.\pipe\findex-agent`, whose ACL admits only SYSTEM,
//!   Administrators and the interactive user ([`crate::winipc`]).
//! - Unix: a socket in the state folder, mode 0600 (its owner and root only).

use std::sync::Arc;

use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};

use crate::control::Control;

/// Default pipe name on Windows.
pub const PIPE: &str = r"\\.\pipe\findex-agent";

/// Longest command line accepted.
const MAX_LINE: usize = 64;

async fn answer<S>(stream: S, control: &Control)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (r, mut w) = tokio::io::split(stream);
    let mut line = String::new();
    let mut r = BufReader::new(r.take(MAX_LINE as u64));
    let reply =
        match tokio::time::timeout(std::time::Duration::from_secs(5), r.read_line(&mut line)).await
        {
            Ok(Ok(_)) => control.command(&line),
            _ => "error no command".to_owned(),
        };
    let _ = w.write_all(format!("{reply}\n").as_bytes()).await;
    let _ = w.shutdown().await;
}

/// Serves the control channel at `name` until the process ends.
///
/// # Errors
/// The pipe or socket can't be created.
#[cfg(windows)]
pub async fn serve(name: &str, control: Arc<Control>) -> anyhow::Result<()> {
    let mut server = crate::winipc::create(name, true)?;
    loop {
        server.connect().await?;
        let connected = server;
        server = crate::winipc::create(name, false)?;
        let c = Arc::clone(&control);
        tokio::spawn(async move { answer(connected, &c).await });
    }
}

/// Serves the control channel at the socket path `name` until the process ends.
///
/// # Errors
/// The socket can't be created.
#[cfg(unix)]
pub async fn serve(name: &str, control: Arc<Control>) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let _ = std::fs::remove_file(name);
    let listener = tokio::net::UnixListener::bind(name)?;
    std::fs::set_permissions(name, std::fs::Permissions::from_mode(0o600))?;
    loop {
        let (stream, _) = listener.accept().await?;
        let c = Arc::clone(&control);
        tokio::spawn(async move { answer(stream, &c).await });
    }
}

/// Sends one command and returns the reply line (used by the UI and `findex-agent control`).
///
/// # Errors
/// The Agent isn't running or doesn't answer.
pub async fn send(name: &str, cmd: &str) -> anyhow::Result<String> {
    #[cfg(windows)]
    let stream = tokio::net::windows::named_pipe::ClientOptions::new().open(name)?;
    #[cfg(unix)]
    let stream = tokio::net::UnixStream::connect(name).await?;
    let (r, mut w) = tokio::io::split(stream);
    w.write_all(format!("{cmd}\n").as_bytes()).await?;
    let mut line = String::new();
    BufReader::new(r).read_line(&mut line).await?;
    Ok(line.trim_end().to_owned())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn round_trip_over_a_socket() -> anyhow::Result<()> {
        let path = std::env::temp_dir().join(format!("findex-ctl-{}.sock", std::process::id()));
        let name = path.to_string_lossy().into_owned();
        let control = Arc::new(Control::default());
        let server = tokio::spawn({
            let (n, c) = (name.clone(), Arc::clone(&control));
            async move { serve(&n, c).await }
        });
        // The listener binds right away; retry briefly until it's there.
        let mut reply = String::new();
        for _ in 0..50 {
            if let Ok(r) = send(&name, "pause").await {
                reply = r;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(reply.contains("paused=true"), "{reply}");
        assert!(control.paused());
        let mode = std::fs::metadata(&path)?.permissions();
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&mode) & 0o777,
            0o600
        );
        server.abort();
        let _ = std::fs::remove_file(&path);
        Ok(())
    }
}
