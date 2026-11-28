//! Secrets that systemd passes to a service in `$CREDENTIALS_DIRECTORY`.
//!
//! A unit that declares `LoadCredential=`, `LoadCredentialEncrypted=` or
//! `SetCredential=` gets each credential as a file named after its ID in a
//! private directory, whose path systemd puts in `$CREDENTIALS_DIRECTORY`
//! (`systemd.exec(5)`). [`Credentials::read`] reads one of them into a
//! [`Secret`].
//!
//! A [`Secret`] has no `Display` implementation, cannot be cloned, and prints
//! as `Secret(<redacted>)` through `Debug`, so logging it with `tracing`'s `?`
//! sigil, `{:?}` or a derived `Debug` of a containing struct never reveals it
//! (tested).
//!
//! It also holds its bytes in a [`zeroize::Zeroizing`] buffer, which is
//! overwritten when the `Secret` is dropped. That relies on the `zeroize`
//! crate and is not verified by a test here. It covers only the buffer the
//! `Secret` owns: not copies a caller makes of what [`Secret::expose`] or
//! [`Secret::expose_str`] return, not earlier reallocations of a `String` or
//! `Vec` handed to [`Secret::from`] or [`Secret::new`], and nothing while the
//! `Secret` is still alive.
//!
//!
//! ```
//! use atenia_common::credentials::Secret;
//!
//! let key = Secret::from(String::from("not-a-real-key"));
//! assert_eq!(format!("{key:?}"), "Secret(<redacted>)");
//! assert_eq!(key.expose(), b"not-a-real-key");
//! ```
//!
//! ```compile_fail,E0277
//! use atenia_common::credentials::Secret;
//!
//! let key = Secret::from(String::from("not-a-real-key"));
//! println!("{key}"); // Secret has no Display implementation.
//! ```

use std::ffi::OsString;
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

/// Largest credential [`Credentials::read`] accepts, 1 MiB. This is AtenIA's
/// own limit: API keys and tokens are far smaller, and a bound keeps a
/// mistaken credential from filling memory.
pub const MAX_SIZE: usize = 1024 * 1024;

/// Errors from reading credentials. They name the credential, never its
/// contents.
#[derive(Debug, thiserror::Error)]
pub enum CredentialError {
    /// `CREDENTIALS_DIRECTORY` is unset or not an absolute path.
    #[error(
        "CREDENTIALS_DIRECTORY is not set to an absolute path (does the unit declare LoadCredential= or LoadCredentialEncrypted=?)"
    )]
    NoDirectory,
    /// The credential name is not a valid credential ID (a file name).
    #[error("invalid credential name {name:?}")]
    InvalidName {
        /// The name that was asked for.
        name: String,
    },
    /// The unit was not given this credential.
    #[error("credential {name:?} not found in {}", .dir.display())]
    NotFound {
        /// The credential name.
        name: String,
        /// The credentials directory that was searched.
        dir: PathBuf,
    },
    /// The credential exists but is not a regular file.
    #[error("credential {name:?} is not a regular file")]
    NotAFile {
        /// The credential name.
        name: String,
    },
    /// The credential is larger than [`MAX_SIZE`], or grew while it was read.
    #[error("credential {name:?} is larger than {max} bytes or changed while it was read")]
    TooLarge {
        /// The credential name.
        name: String,
        /// The limit, [`MAX_SIZE`].
        max: usize,
    },
    /// The credential could not be read.
    #[error("cannot read credential {name:?}: {source}")]
    Read {
        /// The credential name.
        name: String,
        /// The underlying error.
        #[source]
        source: io::Error,
    },
}

/// Bytes that must not be shown: redacted in `Debug`, and the buffer it owns
/// is overwritten on drop (see the [module documentation](self) for what that
/// does not cover).
pub struct Secret(Zeroizing<Vec<u8>>);

impl Secret {
    /// Wraps `bytes`. The vector is moved, not copied.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The secret bytes, for the one place that needs them (an
    /// `Authorization` header, a key derivation). Never log the result.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// The secret as UTF-8 text.
    ///
    /// # Errors
    ///
    /// When the bytes are not UTF-8. The error gives only an offset, not
    /// the bytes.
    pub fn expose_str(&self) -> Result<&str, std::str::Utf8Error> {
        std::str::from_utf8(&self.0)
    }

    /// Length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the secret is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<String> for Secret {
    /// Takes over the string's buffer without copying it.
    fn from(text: String) -> Self {
        Self::new(text.into_bytes())
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Neither the contents nor the length: the length of an API key can
        // tell which provider issued it.
        f.write_str("Secret(<redacted>)")
    }
}

/// The credentials systemd passed to this service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credentials {
    dir: PathBuf,
}

impl Credentials {
    /// The credentials in `$CREDENTIALS_DIRECTORY` of the process environment.
    ///
    /// # Errors
    ///
    /// [`CredentialError::NoDirectory`] when the variable is unset or not an
    /// absolute path.
    pub fn from_env() -> Result<Self, CredentialError> {
        Self::from_lookup(crate::process_env)
    }

    /// The credentials in the `CREDENTIALS_DIRECTORY` that `lookup` returns.
    ///
    /// # Errors
    ///
    /// [`CredentialError::NoDirectory`] when the variable is unset or not an
    /// absolute path.
    pub fn from_lookup<F>(lookup: F) -> Result<Self, CredentialError>
    where
        F: Fn(&str) -> Option<OsString>,
    {
        lookup("CREDENTIALS_DIRECTORY")
            .map(PathBuf::from)
            .filter(|dir| dir.is_absolute())
            .map(Self::new)
            .ok_or(CredentialError::NoDirectory)
    }

    /// The credentials in `dir`.
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// The credentials directory.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Reads credential `name` whole, as systemd stores it (no trailing
    /// newline is removed).
    ///
    /// # Errors
    ///
    /// A [`CredentialError`] when the name is not a valid credential ID, the
    /// credential does not exist, is not a regular file, is larger than
    /// [`MAX_SIZE`] or cannot be read.
    pub fn read(&self, name: &str) -> Result<Secret, CredentialError> {
        if !is_valid_name(name) {
            return Err(CredentialError::InvalidName {
                name: name.to_owned(),
            });
        }
        let read_error = |source: io::Error| CredentialError::Read {
            name: name.to_owned(),
            source,
        };
        let mut file = File::open(self.dir.join(name)).map_err(|source| {
            if source.kind() == io::ErrorKind::NotFound {
                CredentialError::NotFound {
                    name: name.to_owned(),
                    dir: self.dir.clone(),
                }
            } else {
                read_error(source)
            }
        })?;
        let metadata = file.metadata().map_err(read_error)?;
        if !metadata.is_file() {
            return Err(CredentialError::NotAFile {
                name: name.to_owned(),
            });
        }
        let too_large = || CredentialError::TooLarge {
            name: name.to_owned(),
            max: MAX_SIZE,
        };
        let expected = usize::try_from(metadata.len()).map_err(|_| too_large())?;
        if expected > MAX_SIZE {
            return Err(too_large());
        }

        // The buffer is allocated once, one byte larger than the file, and
        // never grows: growing a vector copies it and frees the old block
        // without zeroing it. Filling the extra byte means the file grew.
        let mut buffer = Zeroizing::new(vec![0_u8; expected + 1]);
        let mut filled = 0;
        while filled < buffer.len() {
            match file.read(&mut buffer[filled..]) {
                Ok(0) => break,
                Ok(read) => filled += read,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(read_error(error)),
            }
        }
        if filled > expected {
            return Err(too_large());
        }
        buffer.truncate(filled);
        Ok(Secret(buffer))
    }
}

/// A credential ID is a valid file name: not empty, not `.` or `..`, no `/`
/// and no NUL, at most 255 bytes (`NAME_MAX`).
fn is_valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name != "."
        && name != ".."
        && !name.bytes().any(|b| b == b'/' || b == 0)
}

#[cfg(test)]
mod tests {
    use super::{CredentialError, Credentials, MAX_SIZE, Secret};
    use std::ffi::OsString;
    use std::fs;
    use std::io;
    use std::sync::{Arc, Mutex};

    /// A recognisable value that is obviously not a real key.
    const VALUE: &str = "atenia-test-credential-not-a-real-key";

    fn credentials_with(name: &str, contents: &[u8]) -> (tempfile::TempDir, Credentials) {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(name), contents).unwrap();
        let credentials = Credentials::new(dir.path());
        (dir, credentials)
    }

    #[test]
    fn debug_never_prints_the_secret() {
        #[derive(Debug)]
        #[expect(
            dead_code,
            reason = "the fields are only read through the derived Debug"
        )]
        struct Provider {
            name: &'static str,
            key: Secret,
            spare: Option<Secret>,
            history: Vec<Secret>,
        }

        let secret = Secret::from(VALUE.to_owned());
        assert_eq!(format!("{secret:?}"), "Secret(<redacted>)");
        assert_eq!(format!("{secret:#?}"), "Secret(<redacted>)");

        let provider = Provider {
            name: "example",
            key: Secret::from(VALUE.to_owned()),
            spare: Some(Secret::new(VALUE.as_bytes().to_vec())),
            history: vec![Secret::from(VALUE.to_owned())],
        };
        for text in [format!("{provider:?}"), format!("{provider:#?}")] {
            assert!(!text.contains(VALUE), "{text}");
            assert!(!text.contains("not-a-real"), "{text}");
            assert!(text.contains("<redacted>"), "{text}");
        }
    }

    #[test]
    fn debug_of_a_secret_read_from_disk_is_redacted() {
        let (_dir, credentials) = credentials_with("openai", VALUE.as_bytes());
        let secret = credentials.read("openai").unwrap();
        assert_eq!(secret.expose(), VALUE.as_bytes());
        assert_eq!(secret.expose_str().unwrap(), VALUE);
        let result: Result<Secret, CredentialError> = Ok(secret);
        let text = format!("{result:?}");
        assert!(!text.contains(VALUE), "{text}");
    }

    #[test]
    fn tracing_a_secret_with_debug_does_not_print_it() {
        #[derive(Clone, Default)]
        struct Buffer(Arc<Mutex<Vec<u8>>>);
        impl io::Write for Buffer {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let buffer = Buffer::default();
        let writer = buffer.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        let secret = Secret::from(VALUE.to_owned());
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(key = ?secret, "provider configured");
            tracing::warn!("about to call with {:?}", secret);
        });
        let output = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
        assert!(output.contains("provider configured"), "{output}");
        assert!(output.contains("<redacted>"), "{output}");
        assert!(!output.contains(VALUE), "{output}");
    }

    #[test]
    fn errors_never_contain_the_contents() {
        let big = VALUE.repeat(MAX_SIZE / VALUE.len() + 1);
        let (_dir, credentials) = credentials_with("big", big.as_bytes());
        let error = credentials.read("big").unwrap_err();
        assert!(
            matches!(error, CredentialError::TooLarge { .. }),
            "{error:?}"
        );
        for text in [error.to_string(), format!("{error:?}")] {
            assert!(!text.contains(VALUE), "{text}");
        }

        let not_utf8 = Secret::new(b"atenia-\xff-secret".to_vec());
        let error = not_utf8.expose_str().unwrap_err();
        assert!(!error.to_string().contains("secret"), "{error}");
    }

    #[test]
    fn credentials_are_read_whole_and_exactly() {
        let (_dir, credentials) = credentials_with("token", b"line\n\0binary\n");
        assert_eq!(
            credentials.read("token").unwrap().expose(),
            b"line\n\0binary\n"
        );

        let (_dir, credentials) = credentials_with("empty", b"");
        assert!(credentials.read("empty").unwrap().is_empty());

        let exact = vec![b'k'; MAX_SIZE];
        let (_dir, credentials) = credentials_with("max", &exact);
        assert_eq!(credentials.read("max").unwrap().len(), MAX_SIZE);
    }

    #[test]
    fn a_missing_credential_is_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let credentials = Credentials::new(dir.path());
        match credentials.read("anthropic").unwrap_err() {
            CredentialError::NotFound {
                name,
                dir: searched,
            } => {
                assert_eq!(name, "anthropic");
                assert_eq!(searched, dir.path());
            }
            other => panic!("unexpected error {other:?}"),
        }
    }

    #[test]
    fn a_directory_is_not_a_credential() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("sub")).unwrap();
        let credentials = Credentials::new(dir.path());
        assert!(matches!(
            credentials.read("sub"),
            Err(CredentialError::NotAFile { .. })
        ));
    }

    #[test]
    fn names_that_could_leave_the_directory_are_rejected() {
        let credentials = Credentials::new("/nonexistent");
        let long = "x".repeat(256);
        for name in [
            "",
            ".",
            "..",
            "../etc/shadow",
            "a/b",
            "/etc/shadow",
            "a\0b",
            &long,
        ] {
            assert!(
                matches!(
                    credentials.read(name),
                    Err(CredentialError::InvalidName { .. })
                ),
                "{name:?}"
            );
        }
    }

    #[test]
    fn the_directory_comes_from_credentials_directory() {
        let found = Credentials::from_lookup(|name| {
            (name == "CREDENTIALS_DIRECTORY").then(|| OsString::from("/run/credentials/x.service"))
        })
        .unwrap();
        assert_eq!(
            found.dir(),
            std::path::Path::new("/run/credentials/x.service")
        );

        assert!(matches!(
            Credentials::from_lookup(|_| None),
            Err(CredentialError::NoDirectory)
        ));
        assert!(matches!(
            Credentials::from_lookup(|_| Some(OsString::from("relative/dir"))),
            Err(CredentialError::NoDirectory)
        ));
        assert!(matches!(
            Credentials::from_lookup(|_| Some(OsString::new())),
            Err(CredentialError::NoDirectory)
        ));
    }
}
