//! Writing an export to the descriptor a caller passed, without ever
//! blocking memd.
//!
//! The same rules as taskd's `ExportTrace` (`atenia_taskd::export`,
//! ADR-0016): the descriptor is written in a task of its own, a bounded chunk
//! at a time, in non-blocking mode, and is closed when its reader makes no
//! room for the stall timeout. A pipe or a socket is polled; a regular file
//! is written on a blocking thread; any other kind of descriptor (a terminal,
//! a device) is refused, because it could block a thread for good.
//!
//! Setting `O_NONBLOCK` changes the open file description, which the caller
//! shares: callers pass a pipe or socket end they do not use themselves.

use std::fs::File;
use std::io::{self, Write};
use std::os::fd::OwnedFd;
use std::time::Duration;

use rustix::fs::FileType;
use tokio::net::UnixStream;
use tokio::net::unix::pipe;

/// Why a write ended early.
#[derive(Debug, thiserror::Error)]
pub enum WriteError {
    /// The reader made no room within the stall timeout.
    #[error("the reader made no room for {0:?}")]
    Stalled(Duration),
    /// The write failed (for example `EPIPE`: the reader closed its end).
    #[error("write failed: {0}")]
    Io(#[from] io::Error),
}

/// A descriptor memd writes to without blocking.
#[derive(Debug)]
pub struct DescriptorWriter {
    target: Target,
}

#[derive(Debug)]
enum Target {
    Pipe(pipe::Sender),
    Socket(UnixStream),
    /// `None` only while a write is in flight.
    File(Option<File>),
}

impl DescriptorWriter {
    /// Takes over `fd`.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] for a descriptor that is not
    /// a pipe, a socket or a regular file, or a pipe end not open for
    /// writing, and the error of `fstat` or of the registration with the
    /// runtime.
    pub fn open(fd: OwnedFd) -> io::Result<Self> {
        let kind = FileType::from_raw_mode(rustix::fs::fstat(&fd)?.st_mode);
        let target = match kind {
            FileType::Fifo => Target::Pipe(pipe::Sender::from_owned_fd(fd)?),
            FileType::Socket => {
                let socket = std::os::unix::net::UnixStream::from(fd);
                socket.set_nonblocking(true)?;
                Target::Socket(UnixStream::from_std(socket)?)
            }
            FileType::RegularFile => Target::File(Some(File::from(fd))),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "not a pipe, a socket or a regular file",
                ));
            }
        };
        Ok(Self { target })
    }

    /// Writes all of `chunk`, waiting at most `stall` each time the reader
    /// leaves the descriptor full.
    ///
    /// # Errors
    ///
    /// Returns [`WriteError::Stalled`] when the reader makes no room in
    /// time, and [`WriteError::Io`] when a write fails.
    pub async fn write(&mut self, chunk: Vec<u8>, stall: Duration) -> Result<(), WriteError> {
        match &mut self.target {
            Target::Pipe(p) => {
                let mut written = 0;
                while written < chunk.len() {
                    wait(stall, p.writable()).await?;
                    written += advance(p.try_write(&chunk[written..]))?;
                }
                Ok(())
            }
            Target::Socket(s) => {
                let mut written = 0;
                while written < chunk.len() {
                    wait(stall, s.writable()).await?;
                    written += advance(s.try_write(&chunk[written..]))?;
                }
                Ok(())
            }
            Target::File(slot) => {
                let mut file = slot.take().ok_or_else(|| {
                    io::Error::other("a previous write to this descriptor did not finish")
                })?;
                let (file, result) = tokio::task::spawn_blocking(move || {
                    let result = file.write_all(&chunk);
                    (file, result)
                })
                .await
                .map_err(io::Error::other)?;
                *slot = Some(file);
                result.map_err(WriteError::from)
            }
        }
    }
}

/// Waits for the descriptor to take more bytes, at most `stall`.
async fn wait(
    stall: Duration,
    writable: impl Future<Output = io::Result<()>>,
) -> Result<(), WriteError> {
    tokio::time::timeout(stall, writable)
        .await
        .map_err(|_| WriteError::Stalled(stall))?
        .map_err(WriteError::from)
}

/// The bytes one non-blocking write took: `0` for a spurious wake-up.
fn advance(result: io::Result<usize>) -> Result<usize, WriteError> {
    match result {
        Ok(0) => Err(io::Error::from(io::ErrorKind::WriteZero).into()),
        Ok(n) => Ok(n),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) =>
        {
            Ok(0)
        }
        Err(e) => Err(e.into()),
    }
}
