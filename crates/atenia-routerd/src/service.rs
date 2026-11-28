//! `org.atenia.Router1` on the session bus
//! (`docs/architecture/dbus/Router1.md`), over the [`Router`].
//!
//! Every method is open to the session user: the session bus only accepts
//! connections from the person's own processes.

use std::future::{Future, ready};
use std::os::fd::OwnedFd;

use atenia_proto::catalog::Error;
use atenia_proto::dbus::Caller;
use atenia_proto::dbus::router::{CompleteOptions, ProviderInfo, Router1Service};
use atenia_proto::document::Document;
use atenia_proto::id::{CallId, TaskId};
use atenia_proto::model::ModelRequest;
use atenia_proto::routing::{HardwareTier, LocalStatus, PrivacyMode, ProviderId, RoutingDecision};
use rustix::fs::FileType;

use crate::keys::{self, KeyError};
use crate::router::{EventWriter, Router};

/// The implementation revision (`Version`).
pub const VERSION: u32 = 1;

/// The service.
#[derive(Debug, Clone)]
pub struct RouterService {
    router: Router,
}

impl RouterService {
    /// The service of `router`.
    #[must_use]
    pub const fn new(router: Router) -> Self {
        Self { router }
    }

    /// The router.
    #[must_use]
    pub const fn router(&self) -> &Router {
        &self.router
    }
}

/// The caller's stream descriptor as a writer: the write end of a pipe, or
/// a UNIX socket.
///
/// # Errors
///
/// `InvalidArgument` for any other descriptor.
pub fn event_writer(fd: OwnedFd) -> Result<EventWriter, Error> {
    let stat = rustix::fs::fstat(&fd).map_err(|e| Error::invalid(format!("stream: {e}")))?;
    match FileType::from_raw_mode(stat.st_mode) {
        FileType::Fifo => {
            let sender = tokio::net::unix::pipe::Sender::from_owned_fd(fd)
                .map_err(|_| Error::invalid("stream is not the write end of a pipe"))?;
            Ok(Box::new(sender))
        }
        FileType::Socket => {
            let socket = std::os::unix::net::UnixStream::from(fd);
            socket
                .set_nonblocking(true)
                .map_err(|e| Error::invalid(format!("stream: {e}")))?;
            let socket = tokio::net::UnixStream::from_std(socket)
                .map_err(|_| Error::invalid("stream is not a UNIX stream socket"))?;
            Ok(Box::new(socket))
        }
        _ => Err(Error::invalid("stream is a pipe or a UNIX socket")),
    }
}

impl Router1Service for RouterService {
    async fn complete(
        &self,
        _caller: Caller,
        task_id: TaskId,
        request_json: String,
        stream: OwnedFd,
        options: CompleteOptions,
    ) -> Result<CallId, Error> {
        let request = ModelRequest::from_json(&request_json).map_err(Error::invalid)?;
        let out = event_writer(stream)?;
        self.router
            .complete(task_id, request, out, options.deadline)
            .await
    }

    fn cancel(
        &self,
        _caller: Caller,
        call_id: CallId,
    ) -> impl Future<Output = Result<(), Error>> + Send {
        ready(self.router.cancel(&call_id))
    }

    fn get_routing_decision(
        &self,
        _caller: Caller,
        call_id: CallId,
    ) -> impl Future<Output = Result<RoutingDecision, Error>> + Send {
        ready(self.router.routing_decision(&call_id))
    }

    fn list_providers(
        &self,
        _caller: Caller,
    ) -> impl Future<Output = Result<Vec<ProviderInfo>, Error>> + Send {
        ready(Ok(self.router.list_providers()))
    }

    async fn add_provider(
        &self,
        _caller: Caller,
        id: ProviderId,
        config_toml: String,
        key_fd: OwnedFd,
    ) -> Result<(), Error> {
        let key = keys::read_key(key_fd).await.map_err(|e| match e {
            KeyError::Invalid(_) => Error::invalid(e),
            _ => Error::Unavailable(e.to_string()),
        })?;
        self.router.add_provider(id, &config_toml, key).await
    }

    fn remove_provider(
        &self,
        _caller: Caller,
        id: ProviderId,
    ) -> impl Future<Output = Result<(), Error>> + Send {
        ready(self.router.remove_provider(&id))
    }

    async fn test_provider(
        &self,
        _caller: Caller,
        id: ProviderId,
    ) -> Result<(bool, String), Error> {
        self.router.test_provider(&id).await
    }

    fn set_privacy_mode(
        &self,
        _caller: Caller,
        mode: PrivacyMode,
    ) -> impl Future<Output = Result<(), Error>> + Send {
        ready(self.router.set_privacy_mode(mode))
    }

    fn version(&self) -> u32 {
        VERSION
    }

    fn privacy_mode(&self) -> impl Future<Output = Result<PrivacyMode, Error>> + Send {
        ready(Ok(self.router.privacy_mode()))
    }

    async fn local_status(&self) -> Result<LocalStatus, Error> {
        Ok(self.router.local_status().await)
    }

    async fn local_model(&self) -> Result<Option<String>, Error> {
        Ok(self.router.local_model().await)
    }

    fn hardware_tier(&self) -> impl Future<Output = Result<HardwareTier, Error>> + Send {
        // The hardware tier is measured by T016; until then it is unknown.
        ready(Err(Error::Unavailable(
            "the hardware tier is not measured yet (T016)".into(),
        )))
    }
}
