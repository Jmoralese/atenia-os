//! Provider keys (ADR-0007 "Secrets", threat model C48).
//!
//! A key enters routerd only through a pipe (`Router1.AddProvider`'s
//! `key_fd`, read by [`read_key`]), never as a string argument, so it is in
//! no bus message and no process argument list. It is stored encrypted with
//! `systemd-creds --user encrypt` in
//! `$XDG_CONFIG_HOME/atenia/credentials/<provider>.cred`, which binds it to
//! the person and the machine, and decrypted with `systemd-creds --user
//! decrypt` only when a call needs it ([`SystemdCredsStore`]). Both commands
//! get the key through a pipe too: their arguments are the provider ID and
//! file paths. In memory the key is a [`Secret`], which redacts itself in
//! `Debug` and is overwritten when dropped.
//!
//! The Secret Service API is a possible later backend (ADR-0007); it is not
//! implemented.

use std::collections::HashMap;
use std::fmt;
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use atenia_common::credentials::Secret;
use atenia_proto::routing::ProviderId;
use futures_util::future::BoxFuture;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

/// Longest key routerd accepts: 16 KiB. API keys are far shorter.
pub const MAX_KEY_BYTES: usize = 16 * 1024;

/// How long reading a key pipe or running `systemd-creds` may take.
pub const KEY_TIMEOUT: Duration = Duration::from_secs(30);

/// Why a key could not be read, stored or loaded. Messages never contain
/// the key.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    /// The key is not acceptable.
    #[error("invalid key: {0}")]
    Invalid(&'static str),
    /// No key is stored for the provider.
    #[error("no key is stored for this provider")]
    NotFound,
    /// Reading or writing failed.
    #[error("{0}")]
    Io(String),
    /// `systemd-creds` failed.
    #[error("systemd-creds {0}")]
    Command(String),
}

/// Where keys are kept.
pub trait KeyStore: Send + Sync + fmt::Debug {
    /// Decrypts the key of `id`, for one call.
    fn load(&self, id: &ProviderId) -> BoxFuture<'static, Result<Secret, KeyError>>;
    /// Encrypts and stores `key` for `id`, replacing any earlier key.
    fn store(&self, id: &ProviderId, key: Secret) -> BoxFuture<'static, Result<(), KeyError>>;
    /// Deletes the key of `id`, if any.
    ///
    /// # Errors
    ///
    /// [`KeyError::Io`] when the file exists and cannot be removed.
    fn remove(&self, id: &ProviderId) -> Result<(), KeyError>;
    /// Whether a key is stored for `id`.
    fn has(&self, id: &ProviderId) -> bool;
}

/// Reads a key from a pipe (or a UNIX socket): at most [`MAX_KEY_BYTES`], within
/// [`KEY_TIMEOUT`], one trailing newline removed. A key is printable ASCII
/// without spaces (`!` to `~`), so it can never break the HTTP header it is
/// sent in.
///
/// # Errors
///
/// [`KeyError::Invalid`] for anything that is not a pipe or a socket, an empty key, a
/// key that is too long or holds other bytes; [`KeyError::Io`] when the pipe
/// cannot be read in time.
pub async fn read_key(fd: OwnedFd) -> Result<Secret, KeyError> {
    let mut pipe = key_reader(fd)?;
    // One allocation that never grows: growing would copy the key and free
    // the old block without overwriting it.
    let mut buffer = Zeroizing::new(vec![0_u8; MAX_KEY_BYTES + 2]);
    let mut filled = 0;
    let read = async {
        while filled < buffer.len() {
            match pipe.read(&mut buffer[filled..]).await {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) => return Err(KeyError::Io(format!("cannot read key_fd: {e}"))),
            }
        }
        Ok(())
    };
    tokio::time::timeout(KEY_TIMEOUT, read)
        .await
        .map_err(|_| KeyError::Io("key_fd was not closed in time".into()))??;
    let mut len = filled;
    if buffer[..len].ends_with(b"\n") {
        len -= 1;
        if buffer[..len].ends_with(b"\r") {
            len -= 1;
        }
    }
    if len == 0 {
        return Err(KeyError::Invalid("the key is empty"));
    }
    if len > MAX_KEY_BYTES {
        return Err(KeyError::Invalid("the key is too long"));
    }
    if !buffer[..len].iter().all(|b| (0x21..=0x7e).contains(b)) {
        return Err(KeyError::Invalid(
            "a key is printable ASCII without spaces or control characters",
        ));
    }
    let mut key = Zeroizing::new(Vec::with_capacity(len));
    key.extend_from_slice(&buffer[..len]);
    Ok(Secret::new(std::mem::take(&mut *key)))
}

/// The read end of a pipe or a UNIX stream socket, as an async reader.
fn key_reader(fd: OwnedFd) -> Result<Box<dyn AsyncRead + Send + Unpin>, KeyError> {
    let invalid = |_| KeyError::Invalid("key_fd is the read end of a pipe or a UNIX socket");
    let stat =
        rustix::fs::fstat(&fd).map_err(|_| KeyError::Invalid("key_fd cannot be inspected"))?;
    match rustix::fs::FileType::from_raw_mode(stat.st_mode) {
        rustix::fs::FileType::Fifo => Ok(Box::new(
            tokio::net::unix::pipe::Receiver::from_owned_fd(fd).map_err(invalid)?,
        )),
        rustix::fs::FileType::Socket => {
            let socket = std::os::unix::net::UnixStream::from(fd);
            socket.set_nonblocking(true).map_err(invalid)?;
            Ok(Box::new(
                tokio::net::UnixStream::from_std(socket).map_err(invalid)?,
            ))
        }
        _ => Err(KeyError::Invalid(
            "key_fd is the read end of a pipe or a UNIX socket",
        )),
    }
}

/// Keys encrypted with `systemd-creds --user` (systemd 256 or later).
#[derive(Debug, Clone)]
pub struct SystemdCredsStore {
    dir: PathBuf,
    program: PathBuf,
}

impl SystemdCredsStore {
    /// Keys in `dir`, through the `systemd-creds` at `program`.
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>, program: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            program: program.into(),
        }
    }

    /// The credential file of `id`.
    #[must_use]
    pub fn path(&self, id: &ProviderId) -> PathBuf {
        self.dir.join(format!("{id}.cred"))
    }
}

async fn wait(child: &mut tokio::process::Child) -> Result<(), KeyError> {
    let status = tokio::time::timeout(KEY_TIMEOUT, child.wait())
        .await
        .map_err(|_| KeyError::Command("timed out".into()))?
        .map_err(|e| KeyError::Command(e.to_string()))?;
    if status.success() {
        Ok(())
    } else {
        Err(KeyError::Command(format!("failed ({status})")))
    }
}

impl KeyStore for SystemdCredsStore {
    fn load(&self, id: &ProviderId) -> BoxFuture<'static, Result<Secret, KeyError>> {
        let path = self.path(id);
        let program = self.program.clone();
        let name = id.to_string();
        Box::pin(async move {
            if !path.exists() {
                return Err(KeyError::NotFound);
            }
            let mut child = tokio::process::Command::new(&program)
                .arg("--user")
                .arg("decrypt")
                .arg(format!("--name={name}"))
                .arg(&path)
                .arg("-")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .map_err(|e| KeyError::Command(format!("cannot start: {e}")))?;
            let mut out = child
                .stdout
                .take()
                .ok_or_else(|| KeyError::Command("no output pipe".into()))?;
            let mut buffer = Zeroizing::new(vec![0_u8; MAX_KEY_BYTES + 1]);
            let mut filled = 0;
            let read = async {
                while filled < buffer.len() {
                    match out.read(&mut buffer[filled..]).await {
                        Ok(0) => break,
                        Ok(n) => filled += n,
                        Err(e) => return Err(KeyError::Io(format!("cannot read the key: {e}"))),
                    }
                }
                Ok(())
            };
            tokio::time::timeout(KEY_TIMEOUT, read)
                .await
                .map_err(|_| KeyError::Command("timed out".into()))??;
            wait(&mut child).await?;
            if filled == 0 || filled > MAX_KEY_BYTES {
                return Err(KeyError::Invalid("the stored key has an invalid length"));
            }
            let mut key = Zeroizing::new(Vec::with_capacity(filled));
            key.extend_from_slice(&buffer[..filled]);
            Ok(Secret::new(std::mem::take(&mut *key)))
        })
    }

    fn store(&self, id: &ProviderId, key: Secret) -> BoxFuture<'static, Result<(), KeyError>> {
        let dir = self.dir.clone();
        let path = self.path(id);
        let program = self.program.clone();
        let name = id.to_string();
        Box::pin(async move {
            create_private_dir(&dir)?;
            let tmp = dir.join(format!(".{name}.cred.tmp"));
            let _ = std::fs::remove_file(&tmp);
            let result = async {
                let mut child = tokio::process::Command::new(&program)
                    .arg("--user")
                    .arg("encrypt")
                    .arg(format!("--name={name}"))
                    .arg("-")
                    .arg(&tmp)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .kill_on_drop(true)
                    .spawn()
                    .map_err(|e| KeyError::Command(format!("cannot start: {e}")))?;
                let mut input = child
                    .stdin
                    .take()
                    .ok_or_else(|| KeyError::Command("no input pipe".into()))?;
                tokio::time::timeout(KEY_TIMEOUT, input.write_all(key.expose()))
                    .await
                    .map_err(|_| KeyError::Command("timed out".into()))?
                    .map_err(|e| KeyError::Io(format!("cannot pass the key: {e}")))?;
                drop(input);
                wait(&mut child).await?;
                std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
                    .map_err(|e| KeyError::Io(format!("cannot protect the credential: {e}")))?;
                std::fs::rename(&tmp, &path)
                    .map_err(|e| KeyError::Io(format!("cannot store the credential: {e}")))
            }
            .await;
            if result.is_err() {
                let _ = std::fs::remove_file(&tmp);
            }
            result
        })
    }

    fn remove(&self, id: &ProviderId) -> Result<(), KeyError> {
        match std::fs::remove_file(self.path(id)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(KeyError::Io(format!("cannot remove the credential: {e}"))),
        }
    }

    fn has(&self, id: &ProviderId) -> bool {
        self.path(id).is_file()
    }
}

/// Creates `dir` (and its parents) with mode `0700`.
fn create_private_dir(dir: &Path) -> Result<(), KeyError> {
    std::fs::create_dir_all(dir)
        .and_then(|()| std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)))
        .map_err(|e| KeyError::Io(format!("cannot create {}: {e}", dir.display())))
}

/// Keys in memory, for tests. Cloning shares the keys.
#[derive(Debug, Clone, Default)]
pub struct MemoryKeyStore {
    keys: Arc<Mutex<HashMap<ProviderId, Zeroizing<Vec<u8>>>>>,
}

impl KeyStore for MemoryKeyStore {
    fn load(&self, id: &ProviderId) -> BoxFuture<'static, Result<Secret, KeyError>> {
        let key = self
            .keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id)
            .map(|k| Secret::new(k.to_vec()));
        Box::pin(async move { key.ok_or(KeyError::NotFound) })
    }

    fn store(&self, id: &ProviderId, key: Secret) -> BoxFuture<'static, Result<(), KeyError>> {
        self.keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id.clone(), Zeroizing::new(key.expose().to_vec()));
        Box::pin(async { Ok(()) })
    }

    fn remove(&self, id: &ProviderId) -> Result<(), KeyError> {
        self.keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id);
        Ok(())
    }

    fn has(&self, id: &ProviderId) -> bool {
        self.keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(id)
    }
}
