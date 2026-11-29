//! Downloading a catalog model into the models directory (ADR-0007, threat
//! model C55).
//!
//! What a pull does, in order, and what makes it safe:
//!
//! 1. The request names the model **and the licence the person accepts**
//!    (`<id>:<licence>`, the instance of `atenia-llm-pull@.service`). The
//!    licence must be the catalog's SPDX identifier for that model, exactly;
//!    otherwise nothing is downloaded.
//! 2. One pull per model at a time: an exclusive `flock` on
//!    `downloads/<id>.lock`.
//! 3. A file already in place with the catalog's size and SHA-256 is kept
//!    and nothing is downloaded.
//! 4. The download goes to `downloads/<file>.partial` (created new, mode
//!    0600, never through a symbolic link), outside `models/`, so the
//!    service never sees it. It is hashed while it is written, and stopped
//!    as soon as it exceeds the catalog's size.
//! 5. Only a file of exactly the catalog's size and SHA-256 is synced and
//!    renamed into `models/<file>`. On any failure, and when the pull is
//!    interrupted (the future is dropped), the partial file is removed:
//!    **no partial or unverified file is ever left in place**.

use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};

use rustix::fs::{FlockOperation, Mode, OFlags};
use sha2::{Digest, Sha256 as Hasher};

use crate::catalog::{Catalog, CatalogError, ModelEntry, ModelId, Sha256};
use crate::config::LlmConfig;
use crate::http::{Client, HttpError, Url};

/// Why a pull failed.
#[derive(Debug, thiserror::Error)]
pub enum PullError {
    /// The request is malformed.
    #[error("{0}")]
    Request(String),
    /// The model is not in the catalog.
    #[error(transparent)]
    Catalog(#[from] CatalogError),
    /// The licence named is not the model's.
    #[error(
        "the licence of {model} is {licence}; accept it by naming it: atenia-llm-pull@{model}:{licence}.service"
    )]
    LicenceNotAccepted {
        /// The model.
        model: String,
        /// Its licence.
        licence: String,
    },
    /// Another pull of the same model holds the lock.
    #[error("another pull of {0} is running")]
    Busy(String),
    /// The download failed.
    #[error(transparent)]
    Http(#[from] HttpError),
    /// The server announced or sent a different number of bytes.
    #[error("{url}: {got} bytes, the catalog says {expected}")]
    Size {
        /// What answered.
        url: String,
        /// What the catalog says.
        expected: u64,
        /// What came (or was announced).
        got: u64,
    },
    /// The file does not have the catalog's SHA-256.
    #[error("{url}: SHA-256 is {got}, the catalog says {expected}")]
    Checksum {
        /// What answered.
        url: String,
        /// What the catalog says.
        expected: Sha256,
        /// What the file has.
        got: Sha256,
    },
    /// A file system operation failed.
    #[error("{}: {source}", path.display())]
    Io {
        /// The file or directory.
        path: PathBuf,
        /// What went wrong.
        #[source]
        source: std::io::Error,
    },
}

fn io_error(path: &Path) -> impl FnOnce(std::io::Error) -> PullError + '_ {
    move |source| PullError::Io {
        path: path.to_owned(),
        source,
    }
}

/// What the person asked for: a model and the licence they accept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullRequest {
    /// The model.
    pub model: ModelId,
    /// The licence the person accepts, as they named it.
    pub accepted_licence: String,
}

impl PullRequest {
    /// Parses a unit instance, `<model>:<licence>`.
    ///
    /// # Errors
    ///
    /// [`PullError::Request`] when there is no `:`, the model ID is not
    /// valid, or the licence part is empty.
    pub fn from_instance(instance: &str) -> Result<Self, PullError> {
        let (model, licence) = instance.split_once(':').ok_or_else(|| {
            PullError::Request(format!(
                "'{instance}' does not name the licence accepted: use <model>:<licence>"
            ))
        })?;
        let model = ModelId::new(model).map_err(PullError::Request)?;
        if licence.is_empty() {
            return Err(PullError::Request(format!(
                "'{instance}' does not name the licence accepted"
            )));
        }
        Ok(Self {
            model,
            accepted_licence: licence.to_owned(),
        })
    }
}

/// The state directory of atenia-llm and what is in it.
#[derive(Debug, Clone)]
pub struct Store {
    root: PathBuf,
}

impl Store {
    /// The store at `root` (`/var/lib/atenia-llm` on the system).
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// `<root>/models`: what the service loads.
    #[must_use]
    pub fn models_dir(&self) -> PathBuf {
        self.root.join("models")
    }

    /// `<root>/downloads`: locks and partial files.
    #[must_use]
    pub fn downloads_dir(&self) -> PathBuf {
        self.root.join("downloads")
    }

    /// Where `entry` lives once pulled.
    #[must_use]
    pub fn model_path(&self, entry: &ModelEntry) -> PathBuf {
        self.models_dir().join(&entry.file)
    }

    fn partial_path(&self, entry: &ModelEntry) -> PathBuf {
        self.downloads_dir().join(format!("{}.partial", entry.file))
    }

    /// The catalog models whose file is in place with the catalog's size
    /// (the SHA-256 was checked when it was pulled).
    #[must_use]
    pub fn installed<'c>(&self, catalog: &'c Catalog) -> Vec<&'c ModelEntry> {
        catalog
            .models()
            .filter(|m| {
                std::fs::symlink_metadata(self.model_path(m))
                    .is_ok_and(|md| md.is_file() && md.len() == m.size)
            })
            .collect()
    }
}

/// How a pull ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PullOutcome {
    /// The file was downloaded, verified and put in place.
    Downloaded {
        /// Where it is.
        path: PathBuf,
        /// Where it came from, after redirects, without the query.
        from: String,
    },
    /// A verified file was already in place.
    AlreadyPresent {
        /// Where it is.
        path: PathBuf,
    },
}

/// Creates `dir` (mode 0700) if it is missing; it must be a directory, not a
/// symbolic link.
fn ensure_private_dir(dir: &Path) -> Result<(), PullError> {
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => return Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(io_error(dir)(e)),
    }
    let md = std::fs::symlink_metadata(dir).map_err(io_error(dir))?;
    if !md.is_dir() {
        return Err(io_error(dir)(std::io::Error::other("not a directory")));
    }
    Ok(())
}

/// Opens a file that must not be a symbolic link.
fn open_no_follow(path: &Path, flags: OFlags, mode: u32) -> Result<File, PullError> {
    rustix::fs::open(
        path,
        flags | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(mode),
    )
    .map(File::from)
    .map_err(|e| io_error(path)(e.into()))
}

/// The lock of one model's pulls, released when dropped.
struct Lock {
    _file: File,
}

fn lock(store: &Store, id: &ModelId) -> Result<Lock, PullError> {
    let path = store.downloads_dir().join(format!("{id}.lock"));
    let file = open_no_follow(&path, OFlags::CREATE | OFlags::RDWR, 0o600)?;
    match rustix::fs::flock(&file, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(Lock { _file: file }),
        Err(rustix::io::Errno::WOULDBLOCK) => Err(PullError::Busy(id.to_string())),
        Err(e) => Err(io_error(&path)(e.into())),
    }
}

/// Removes the partial file when dropped, unless it was renamed into place.
struct PartialFile {
    path: PathBuf,
    armed: bool,
}

impl Drop for PartialFile {
    fn drop(&mut self) {
        if self.armed
            && let Err(e) = std::fs::remove_file(&self.path)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(path = %self.path.display(), error = %e, "cannot remove the partial download");
        }
    }
}

/// Whether the file at `path` is a regular file with `entry`'s size and
/// SHA-256.
///
/// # Errors
///
/// [`PullError::Io`] when it exists but cannot be read.
pub fn verify_file(path: &Path, entry: &ModelEntry) -> Result<bool, PullError> {
    let md = match std::fs::symlink_metadata(path) {
        Ok(md) => md,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(io_error(path)(e)),
    };
    if !md.is_file() || md.len() != entry.size {
        return Ok(false);
    }
    let mut file = open_no_follow(path, OFlags::RDONLY, 0)?;
    let mut hasher = Hasher::new();
    let mut buffer = vec![0_u8; 1 << 20];
    loop {
        let n = file.read(&mut buffer).map_err(io_error(path))?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
    }
    Ok(Sha256(hasher.finalize().into()) == entry.sha256)
}

/// Where `entry` is downloaded from: the mirror's `<base>/<file>` when one
/// is configured, else its catalog URL.
///
/// # Errors
///
/// [`PullError::Http`] when the URL cannot be parsed (the catalog and the
/// configuration were checked on load, so only a changed constant could do
/// that).
pub fn source_url(entry: &ModelEntry, config: &LlmConfig) -> Result<Url, PullError> {
    Ok(match &config.pull.mirror {
        Some(mirror) => Url::parse(mirror)?.join_file(&entry.file),
        None => Url::parse(&entry.url)?,
    })
}

/// Pulls `request` into `store`.
///
/// # Errors
///
/// [`PullError`]; the models directory is then unchanged and no partial
/// file remains.
pub async fn pull(
    catalog: &Catalog,
    config: &LlmConfig,
    request: &PullRequest,
    store: &Store,
    client: &Client,
) -> Result<PullOutcome, PullError> {
    let entry = catalog.model(request.model.as_str())?;
    if !entry.licence_is(&request.accepted_licence) {
        return Err(PullError::LicenceNotAccepted {
            model: entry.id.to_string(),
            licence: entry.licence.clone(),
        });
    }
    tracing::info!(
        model = %entry.id,
        licence = %entry.licence,
        "the licence of the model is accepted"
    );
    let models = store.models_dir();
    let downloads = store.downloads_dir();
    ensure_private_dir(&models)?;
    ensure_private_dir(&downloads)?;
    let _lock = lock(store, &entry.id)?;

    let target = store.model_path(entry);
    if verify_file(&target, entry)? {
        return Ok(PullOutcome::AlreadyPresent { path: target });
    }

    let url = source_url(entry, config)?;
    let partial_path = store.partial_path(entry);
    // Left by a pull that was killed: the lock says no other pull uses it.
    match std::fs::remove_file(&partial_path) {
        Ok(()) => {
            tracing::info!(path = %partial_path.display(), "removed a partial download left by an earlier pull");
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(io_error(&partial_path)(e)),
    }
    let mut file = open_no_follow(
        &partial_path,
        OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY,
        0o600,
    )?;
    let mut partial = PartialFile {
        path: partial_path.clone(),
        armed: true,
    };

    tracing::info!(model = %entry.id, url = %url, size = entry.size, "downloading");
    let mut response = client.get(&url).await?;
    let from = response.url.without_query();
    if let Some(announced) = response.content_length
        && announced != entry.size
    {
        return Err(PullError::Size {
            url: from,
            expected: entry.size,
            got: announced,
        });
    }
    let mut hasher = Hasher::new();
    let mut written: u64 = 0;
    while let Some(chunk) = response.chunk().await? {
        written += chunk.len() as u64;
        if written > entry.size {
            return Err(PullError::Size {
                url: from,
                expected: entry.size,
                got: written,
            });
        }
        hasher.update(&chunk);
        file.write_all(&chunk).map_err(io_error(&partial_path))?;
    }
    if written != entry.size {
        return Err(PullError::Size {
            url: from,
            expected: entry.size,
            got: written,
        });
    }
    let got = Sha256(hasher.finalize().into());
    if got != entry.sha256 {
        return Err(PullError::Checksum {
            url: from,
            expected: entry.sha256,
            got,
        });
    }
    file.sync_all().map_err(io_error(&partial_path))?;
    drop(file);
    std::fs::rename(&partial_path, &target).map_err(io_error(&target))?;
    partial.armed = false;
    // The rename is durable once the directory is synced.
    File::open(&models)
        .and_then(|d| d.sync_all())
        .map_err(io_error(&models))?;
    tracing::info!(model = %entry.id, path = %target.display(), "model verified and in place");
    Ok(PullOutcome::Downloaded { path: target, from })
}

/// The owner of a file, for checks of the service's own files.
///
/// # Errors
///
/// [`PullError::Io`] when its metadata cannot be read.
pub fn owner_of(path: &Path) -> Result<u32, PullError> {
    std::fs::symlink_metadata(path)
        .map(|md| md.uid())
        .map_err(io_error(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instances_name_the_licence() {
        let r = PullRequest::from_instance("qwen3-0.6b-q8_0:Apache-2.0").unwrap();
        assert_eq!(r.model.as_str(), "qwen3-0.6b-q8_0");
        assert_eq!(r.accepted_licence, "Apache-2.0");
        for bad in [
            "qwen3-0.6b-q8_0",
            "qwen3-0.6b-q8_0:",
            ":Apache-2.0",
            "Bad:Apache-2.0",
        ] {
            assert!(PullRequest::from_instance(bad).is_err(), "{bad}");
        }
    }
}
