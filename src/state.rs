//! The Agent's private state folder: Device Credential, Install Nonce, pinned Server Identity
//! Key and the rolling Session Token. Files are created owner-only.

use std::path::{Path, PathBuf};

use anyhow::Context as _;
use ed25519_dalek::{SigningKey, VerifyingKey};

pub(crate) struct State {
    dir: PathBuf,
}

/// Lowercase hex.
#[cfg(test)]
pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Parses lowercase or uppercase hex.
pub(crate) fn unhex(s: &str) -> anyhow::Result<Vec<u8>> {
    anyhow::ensure!(s.len().is_multiple_of(2), "hex string has odd length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).context("invalid hex"))
        .collect()
}

fn random<const N: usize>() -> anyhow::Result<[u8; N]> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|e| anyhow::anyhow!("random source: {e}"))?;
    Ok(b)
}

#[cfg(unix)]
fn write_private(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let tmp = path.with_extension("tmp");
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .with_context(|| format!("write {}", tmp.display()))?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(not(unix))]
fn write_private(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    use std::io::Write as _;
    // Flushed before the rename: a power loss must not leave an empty Session Token.
    let tmp = path.with_extension("tmp");
    let mut f = std::fs::File::create(&tmp).with_context(|| format!("write {}", tmp.display()))?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)?;
    Ok(())
}

impl State {
    pub(crate) fn open(dir: &Path) -> anyhow::Result<Self> {
        std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
        Ok(Self {
            dir: dir.to_path_buf(),
        })
    }

    fn read(&self, name: &str) -> anyhow::Result<Option<Vec<u8>>> {
        let path = self.dir.join(name);
        match std::fs::read(&path) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
        }
    }

    /// The Device Credential, created on first use.
    pub(crate) fn device_key(&self) -> anyhow::Result<SigningKey> {
        let secret: [u8; 32] = if let Some(b) = self.read("device.key")? {
            b.as_slice()
                .try_into()
                .context("device.key must be 32 bytes")?
        } else {
            let s = random::<32>()?;
            write_private(&self.dir.join("device.key"), &s)?;
            s
        };
        Ok(SigningKey::from_bytes(&secret))
    }

    /// The Install Nonce, created on first use.
    pub(crate) fn install_nonce(&self) -> anyhow::Result<Vec<u8>> {
        if let Some(b) = self.read("install.nonce")? {
            return Ok(b);
        }
        let n = random::<16>()?.to_vec();
        write_private(&self.dir.join("install.nonce"), &n)?;
        Ok(n)
    }

    pub(crate) fn pin_server_key(&self, key: &[u8]) -> anyhow::Result<()> {
        let k: [u8; 32] = key.try_into().context("server key must be 32 bytes")?;
        VerifyingKey::from_bytes(&k).context("not a valid Ed25519 public key")?;
        write_private(&self.dir.join("server.pub"), key)
    }

    pub(crate) fn server_key(&self) -> anyhow::Result<VerifyingKey> {
        let b = self
            .read("server.pub")?
            .context("no pinned server key: run `findex-agent pin <state> <server-key-hex>`")?;
        let k: [u8; 32] = b
            .as_slice()
            .try_into()
            .context("server.pub must be 32 bytes")?;
        Ok(VerifyingKey::from_bytes(&k)?)
    }

    pub(crate) fn set_server_url(&self, url: &str) -> anyhow::Result<()> {
        write_private(&self.dir.join("server.url"), url.as_bytes())
    }

    pub(crate) fn server_url(&self) -> anyhow::Result<String> {
        let b = self
            .read("server.url")?
            .context("not enrolled: run `findex-agent enroll <state> <code>`")?;
        Ok(String::from_utf8(b)?)
    }

    pub(crate) fn session_token(&self) -> anyhow::Result<Vec<u8>> {
        Ok(self.read("session.token")?.unwrap_or_default())
    }

    pub(crate) fn set_session_token(&self, token: &[u8]) -> anyhow::Result<()> {
        write_private(&self.dir.join("session.token"), token)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trips() -> anyhow::Result<()> {
        assert_eq!(hex(&[0, 15, 255]), "000fff");
        assert_eq!(unhex("000FFF")?, [0, 15, 255]);
        assert!(unhex("abc").is_err());
        Ok(())
    }

    #[test]
    fn keys_persist_across_opens() -> anyhow::Result<()> {
        let dir = std::env::temp_dir().join(format!("findex-agent-state-{}", std::process::id()));
        let a = State::open(&dir)?.device_key()?;
        let b = State::open(&dir)?.device_key()?;
        assert_eq!(a.to_bytes(), b.to_bytes());
        assert_eq!(
            State::open(&dir)?.install_nonce()?,
            State::open(&dir)?.install_nonce()?
        );
        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }
}
