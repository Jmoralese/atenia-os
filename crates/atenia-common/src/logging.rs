//! `tracing` set up the same way in every AtenIA component.
//!
//! In production a service runs under systemd with its standard error
//! connected to the journal. systemd then sets `JOURNAL_STREAM` to the device
//! and inode of that stream, so that a service can "upgrade" to the journal's
//! native protocol and keep structured fields (`systemd.exec(5)`). With
//! [`LogOutput::Auto`], logging goes to the journal when `JOURNAL_STREAM`
//! matches standard error, and to standard error as readable multi-line text
//! otherwise (a developer's terminal, a test, a container).
//!
//! Events go to the journal with their fields as journal fields, upper-cased
//! and without a prefix, so `tracing::info!(atenia_task = %id, "started")`
//! arrives as `ATENIA_TASK=…`, ready for `journalctl ATENIA_TASK=…`.
//!
//! The level filter comes from `ATENIA_LOG` (default `info`), in the syntax
//! of [`tracing_subscriber::filter::Targets`]: a default level and
//! comma-separated `target=level` pairs, for example
//! `warn,atenia_taskd=debug`.
//!
//! Never log secrets or whole prompts at `info` (`docs/process/ENGINEERING.md`).
//! [`crate::credentials::Secret`] redacts itself if logged by mistake.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, IsTerminal};
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;

use tracing::Subscriber;
use tracing_subscriber::filter::{LevelFilter, Targets};
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt;

/// Environment variable holding the level filter.
pub const FILTER_VAR: &str = "ATENIA_LOG";

/// Where log events go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogOutput {
    /// The systemd journal, through its native protocol.
    Journal,
    /// Standard error, as readable multi-line text (coloured on a terminal).
    Stderr,
    /// The journal when standard error is the journal (`JOURNAL_STREAM`
    /// matches it), standard error otherwise. If the journal's socket cannot
    /// be reached, standard error, which systemd connects to the journal
    /// anyway.
    Auto,
}

/// Errors from setting up logging.
#[derive(Debug, thiserror::Error)]
pub enum LogError {
    /// The level filter does not parse.
    #[error("invalid {FILTER_VAR} filter {filter:?}: {message}")]
    InvalidFilter {
        /// The filter text.
        filter: String,
        /// What is wrong with it.
        message: String,
    },
    /// [`LogOutput::Journal`] was asked for and the journal cannot be reached.
    #[error("cannot connect to the systemd journal: {0}")]
    Journal(#[source] io::Error),
    /// A global subscriber was already installed in this process.
    #[error("logging was already initialised in this process")]
    AlreadyInitialised,
}

/// How to set up logging.
#[derive(Debug, Clone)]
pub struct LogSettings {
    /// The program name the journal records as `SYSLOG_IDENTIFIER`, such as
    /// `atenia-taskd`.
    pub identifier: String,
    /// Where events go.
    pub output: LogOutput,
    /// Which events are kept.
    pub filter: Targets,
}

impl LogSettings {
    /// [`LogOutput::Auto`] with the filter from `ATENIA_LOG` in the process
    /// environment.
    ///
    /// # Errors
    ///
    /// [`LogError::InvalidFilter`] when `ATENIA_LOG` does not parse.
    pub fn from_env(identifier: impl Into<String>) -> Result<Self, LogError> {
        Self::from_lookup(identifier, crate::process_env)
    }

    /// [`LogOutput::Auto`] with the filter from `ATENIA_LOG` as `lookup`
    /// returns it; `info` when it is unset or empty.
    ///
    /// # Errors
    ///
    /// [`LogError::InvalidFilter`] when the filter does not parse.
    pub fn from_lookup<F>(identifier: impl Into<String>, lookup: F) -> Result<Self, LogError>
    where
        F: Fn(&str) -> Option<OsString>,
    {
        let filter = match lookup(FILTER_VAR) {
            Some(value) if !value.is_empty() => parse_filter(&value.to_string_lossy())?,
            _ => Targets::new().with_default(LevelFilter::INFO),
        };
        Ok(Self {
            identifier: identifier.into(),
            output: LogOutput::Auto,
            filter,
        })
    }
}

/// Parses a level filter such as `info` or `warn,atenia_taskd=debug`.
///
/// # Errors
///
/// [`LogError::InvalidFilter`] when the text does not parse.
pub fn parse_filter(text: &str) -> Result<Targets, LogError> {
    text.parse().map_err(
        |error: tracing_subscriber::filter::ParseError| LogError::InvalidFilter {
            filter: text.to_owned(),
            message: error.to_string(),
        },
    )
}

/// Installs the global `tracing` subscriber for this process from the
/// environment ([`LogSettings::from_env`]). Call it once, first thing in
/// `main`.
///
/// # Errors
///
/// A [`LogError`] when the filter does not parse or a subscriber is already
/// installed.
pub fn init(identifier: &str) -> Result<LogOutput, LogError> {
    init_with(LogSettings::from_env(identifier)?)
}

/// Installs the global `tracing` subscriber described by `settings`, and
/// returns the output it chose ([`LogOutput::Journal`] or
/// [`LogOutput::Stderr`]).
///
/// # Errors
///
/// [`LogError::Journal`] when the journal was asked for explicitly and cannot
/// be reached, [`LogError::AlreadyInitialised`] when a subscriber is already
/// installed.
pub fn init_with(settings: LogSettings) -> Result<LogOutput, LogError> {
    let output = match settings.output {
        LogOutput::Auto => choose_output(
            crate::process_env("JOURNAL_STREAM").as_deref(),
            stderr_identity(),
        ),
        explicit => explicit,
    };
    let (subscriber, chosen, journal_error) = match output {
        LogOutput::Journal => match journal_subscriber(&settings) {
            Ok(subscriber) => (subscriber, LogOutput::Journal, None),
            Err(error) if settings.output == LogOutput::Auto => {
                let ansi = io::stderr().is_terminal();
                let subscriber = stderr_subscriber(settings.filter, io::stderr, ansi);
                (subscriber, LogOutput::Stderr, Some(error))
            }
            Err(error) => return Err(LogError::Journal(error)),
        },
        LogOutput::Stderr | LogOutput::Auto => {
            let ansi = io::stderr().is_terminal();
            let subscriber = stderr_subscriber(settings.filter, io::stderr, ansi);
            (subscriber, LogOutput::Stderr, None)
        }
    };
    tracing::subscriber::set_global_default(subscriber)
        .map_err(|_| LogError::AlreadyInitialised)?;
    if let Some(error) = journal_error {
        tracing::warn!(%error, "the journal socket is unreachable; logging to standard error");
    }
    Ok(chosen)
}

/// Decides [`LogOutput::Auto`]: the journal when `journal_stream` (the value
/// of `JOURNAL_STREAM`, `<device>:<inode>` in decimal) names the same file as
/// `stderr` (its device and inode), standard error otherwise.
#[must_use]
pub fn choose_output(journal_stream: Option<&OsStr>, stderr: Option<(u64, u64)>) -> LogOutput {
    let parsed = journal_stream
        .and_then(OsStr::to_str)
        .and_then(|value| value.split_once(':'))
        .and_then(|(device, inode)| Some((device.parse().ok()?, inode.parse().ok()?)));
    match (parsed, stderr) {
        (Some(journal), Some(stderr)) if journal == stderr => LogOutput::Journal,
        _ => LogOutput::Stderr,
    }
}

/// Device and inode of standard error, if it is open.
fn stderr_identity() -> Option<(u64, u64)> {
    let fd = io::stderr().as_fd().try_clone_to_owned().ok()?;
    let metadata = File::from(fd).metadata().ok()?;
    Some((metadata.dev(), metadata.ino()))
}

fn journal_subscriber(settings: &LogSettings) -> io::Result<Box<dyn Subscriber + Send + Sync>> {
    let journal = tracing_journald::layer()?
        .with_syslog_identifier(settings.identifier.clone())
        .with_field_prefix(None);
    Ok(Box::new(
        tracing_subscriber::registry()
            .with(journal)
            .with(settings.filter.clone()),
    ))
}

fn stderr_subscriber<W>(filter: Targets, writer: W, ansi: bool) -> Box<dyn Subscriber + Send + Sync>
where
    W: for<'writer> MakeWriter<'writer> + Send + Sync + 'static,
{
    let text = tracing_subscriber::fmt::layer()
        .pretty()
        .with_ansi(ansi)
        .with_writer(writer);
    Box::new(tracing_subscriber::registry().with(text).with(filter))
}

#[cfg(test)]
mod tests {
    use super::{LogError, LogOutput, LogSettings, choose_output, parse_filter, stderr_subscriber};
    use std::ffi::{OsStr, OsString};
    use std::io;
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::filter::LevelFilter;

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

    impl Buffer {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    #[test]
    fn journal_is_chosen_only_when_journal_stream_is_stderr() {
        let stream = Some(OsStr::new("64769:123456"));
        assert_eq!(
            choose_output(stream, Some((64769, 123_456))),
            LogOutput::Journal
        );
        // Standard error was redirected after systemd started the service.
        assert_eq!(choose_output(stream, Some((64769, 999))), LogOutput::Stderr);
        assert_eq!(choose_output(stream, Some((1, 123_456))), LogOutput::Stderr);
        assert_eq!(choose_output(stream, None), LogOutput::Stderr);
        assert_eq!(
            choose_output(None, Some((64769, 123_456))),
            LogOutput::Stderr
        );
        for malformed in [
            "",
            "64769",
            "64769:",
            ":123456",
            "a:b",
            "64769:123456:7",
            "-1:2",
        ] {
            assert_eq!(
                choose_output(Some(OsStr::new(malformed)), Some((64769, 123_456))),
                LogOutput::Stderr,
                "{malformed:?}"
            );
        }
    }

    #[test]
    fn the_filter_defaults_to_info_and_comes_from_atenia_log() {
        let settings = LogSettings::from_lookup("atenia-test", |_| None).unwrap();
        assert_eq!(settings.output, LogOutput::Auto);
        assert_eq!(settings.identifier, "atenia-test");
        assert_eq!(settings.filter.default_level(), Some(LevelFilter::INFO));

        let empty = LogSettings::from_lookup("t", |_| Some(OsString::new())).unwrap();
        assert_eq!(empty.filter.default_level(), Some(LevelFilter::INFO));

        let settings = LogSettings::from_lookup("t", |name| {
            (name == "ATENIA_LOG").then(|| OsString::from("warn,atenia_taskd=debug"))
        })
        .unwrap();
        assert_eq!(settings.filter.default_level(), Some(LevelFilter::WARN));
        assert!(
            settings
                .filter
                .would_enable("atenia_taskd", &tracing::Level::DEBUG)
        );
        assert!(!settings.filter.would_enable("zbus", &tracing::Level::INFO));
    }

    #[test]
    fn an_invalid_filter_is_an_error_naming_it() {
        let error =
            LogSettings::from_lookup("t", |_| Some(OsString::from("atenia=loud"))).unwrap_err();
        assert!(matches!(error, LogError::InvalidFilter { .. }), "{error:?}");
        let text = error.to_string();
        assert!(text.contains("ATENIA_LOG"), "{text}");
        assert!(text.contains("atenia=loud"), "{text}");
        assert!(parse_filter("info,atenia_capd=trace").is_ok());
    }

    #[test]
    fn stderr_output_is_readable_text_and_honours_the_filter() {
        let buffer = Buffer::default();
        let writer = buffer.clone();
        let subscriber =
            stderr_subscriber(parse_filter("info").unwrap(), move || writer.clone(), false);
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(atenia_task = "t-1", "task started");
            tracing::debug!("hidden detail");
        });
        let text = buffer.text();
        assert!(text.contains("task started"), "{text}");
        assert!(text.contains("atenia_task"), "{text}");
        assert!(text.contains("t-1"), "{text}");
        assert!(!text.contains("hidden detail"), "{text}");
        // No colour escapes when ANSI is off (not a terminal).
        assert!(!text.contains('\u{1b}'), "{text:?}");
    }
}
