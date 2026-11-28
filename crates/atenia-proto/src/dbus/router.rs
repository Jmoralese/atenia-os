//! `org.atenia.Router1` (`data/dbus/org.atenia.Router1.xml`), served by
//! atenia-routerd on the session bus.
//!
//! `request_json` (`atenia.router.request/1`) and `config_toml`
//! (`atenia.provider/1`) are passed to the service as text; their types are
//! [`crate::model::ModelRequest`] and [`crate::model::ProviderConfig`], and
//! the stream's events are [`crate::model::ModelEvent`].

use std::future::Future;
use std::os::fd::OwnedFd;
use std::time::Duration;

use zbus::message::Header;
use zbus::{interface, proxy};

use super::{Caller, Dict, dict_value, owned_value, parse_arg, server_failure, unknown_key};
use crate::catalog::Error;
use crate::document::Document;
use crate::id::{CallId, TaskId};
use crate::routing::{HardwareTier, LocalStatus, PrivacyMode, ProviderId, RoutingDecision};
use crate::time::{duration_from_wire, duration_to_wire};

/// Bus name of the router.
pub const BUS_NAME: &str = "org.atenia.Router1";
/// Object of the router.
pub const PATH: &str = "/org/atenia/Router1";
/// Interface of the router.
pub const INTERFACE: &str = "org.atenia.Router1";

/// The options of `Complete`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CompleteOptions {
    /// `deadline_us`: how long the call may take.
    pub deadline: Option<Duration>,
}

impl CompleteOptions {
    /// Reads the options, refusing unknown keys and wrong types.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidArgument`].
    pub fn from_dict(dict: Dict) -> Result<Self, Error> {
        let mut o = Self::default();
        for (key, value) in dict {
            match key.as_str() {
                "deadline_us" => {
                    o.deadline = Some(duration_from_wire(dict_value(&key, value)?));
                }
                _ => return Err(unknown_key(&key)),
            }
        }
        Ok(o)
    }

    /// The options as `Complete` takes them.
    ///
    /// # Errors
    ///
    /// As [`owned_value`].
    pub fn to_dict(self) -> Result<Dict, Error> {
        let mut d = Dict::new();
        if let Some(deadline) = self.deadline {
            d.insert(
                "deadline_us".into(),
                owned_value(duration_to_wire(deadline))?,
            );
        }
        Ok(d)
    }
}

/// One item of `ListProviders`. It never holds a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderInfo {
    /// Provider ID.
    pub id: ProviderId,
    /// Adapter family.
    pub adapter: String,
    /// HTTPS base URL.
    pub base_url: String,
    /// Whether a credential is stored.
    pub has_credential: bool,
}

/// One item of `ListProviders` on the wire: `(id, adapter, base_url,
/// has_credential)`.
pub type WireProviderInfo = (String, String, String, bool);

impl ProviderInfo {
    /// The item as `ListProviders` returns it.
    #[must_use]
    pub fn to_wire(&self) -> WireProviderInfo {
        (
            self.id.to_string(),
            self.adapter.clone(),
            self.base_url.clone(),
            self.has_credential,
        )
    }
}

/// The service behind `org.atenia.Router1`, implemented by atenia-routerd.
pub trait Router1Service: Send + Sync + 'static {
    /// `Complete`: routes one model call; events go to `stream`.
    fn complete(
        &self,
        caller: Caller,
        task_id: TaskId,
        request_json: String,
        stream: OwnedFd,
        options: CompleteOptions,
    ) -> impl Future<Output = Result<CallId, Error>> + Send;

    /// `Cancel`.
    fn cancel(
        &self,
        caller: Caller,
        call_id: CallId,
    ) -> impl Future<Output = Result<(), Error>> + Send;

    /// `GetRoutingDecision`.
    fn get_routing_decision(
        &self,
        caller: Caller,
        call_id: CallId,
    ) -> impl Future<Output = Result<RoutingDecision, Error>> + Send;

    /// `ListProviders`.
    fn list_providers(
        &self,
        caller: Caller,
    ) -> impl Future<Output = Result<Vec<ProviderInfo>, Error>> + Send;

    /// `AddProvider`: the key is read from `key_fd`.
    fn add_provider(
        &self,
        caller: Caller,
        id: ProviderId,
        config_toml: String,
        key_fd: OwnedFd,
    ) -> impl Future<Output = Result<(), Error>> + Send;

    /// `RemoveProvider`.
    fn remove_provider(
        &self,
        caller: Caller,
        id: ProviderId,
    ) -> impl Future<Output = Result<(), Error>> + Send;

    /// `TestProvider`: whether it works, and a message without key or body.
    fn test_provider(
        &self,
        caller: Caller,
        id: ProviderId,
    ) -> impl Future<Output = Result<(bool, String), Error>> + Send;

    /// `SetPrivacyMode`.
    fn set_privacy_mode(
        &self,
        caller: Caller,
        mode: PrivacyMode,
    ) -> impl Future<Output = Result<(), Error>> + Send;

    /// `Version` property.
    fn version(&self) -> u32;

    /// `PrivacyMode` property.
    fn privacy_mode(&self) -> impl Future<Output = Result<PrivacyMode, Error>> + Send;

    /// `LocalStatus` property.
    fn local_status(&self) -> impl Future<Output = Result<LocalStatus, Error>> + Send;

    /// `LocalModel` property; `None` if no model is loaded.
    fn local_model(&self) -> impl Future<Output = Result<Option<String>, Error>> + Send;

    /// `HardwareTier` property.
    fn hardware_tier(&self) -> impl Future<Output = Result<HardwareTier, Error>> + Send;
}

/// The zbus server of `org.atenia.Router1` for a [`Router1Service`], to
/// register at [`PATH`].
#[derive(Debug)]
pub struct Router1Server<S> {
    service: S,
}

impl<S> Router1Server<S> {
    /// A server for `service`.
    pub const fn new(service: S) -> Self {
        Self { service }
    }

    /// The service.
    pub const fn service(&self) -> &S {
        &self.service
    }
}

#[interface(name = "org.atenia.Router1", introspection_docs = false)]
impl<S: Router1Service> Router1Server<S> {
    #[zbus(out_args("call_id"))]
    async fn complete(
        &self,
        task_id: String,
        request_json: String,
        stream: zbus::OwnedFd,
        options: Dict,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<String, Error> {
        let task_id = parse_arg("task_id", &task_id)?;
        let options = CompleteOptions::from_dict(options)?;
        let id = self
            .service
            .complete(
                Caller::from_header(&header),
                task_id,
                request_json,
                stream.into(),
                options,
            )
            .await?;
        Ok(id.into())
    }

    async fn cancel(
        &self,
        call_id: String,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), Error> {
        let call_id = parse_arg("call_id", &call_id)?;
        self.service
            .cancel(Caller::from_header(&header), call_id)
            .await
    }

    #[zbus(out_args("routing_json"))]
    async fn get_routing_decision(
        &self,
        call_id: String,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<String, Error> {
        let call_id = parse_arg("call_id", &call_id)?;
        let decision = self
            .service
            .get_routing_decision(Caller::from_header(&header), call_id)
            .await?;
        decision.to_json().map_err(|e| server_failure(&e))
    }

    #[zbus(out_args("providers"))]
    async fn list_providers(
        &self,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<Vec<WireProviderInfo>, Error> {
        Ok(self
            .service
            .list_providers(Caller::from_header(&header))
            .await?
            .iter()
            .map(ProviderInfo::to_wire)
            .collect())
    }

    async fn add_provider(
        &self,
        id: String,
        config_toml: String,
        key_fd: zbus::OwnedFd,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), Error> {
        let id = parse_arg("id", &id)?;
        self.service
            .add_provider(Caller::from_header(&header), id, config_toml, key_fd.into())
            .await
    }

    async fn remove_provider(
        &self,
        id: String,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), Error> {
        let id = parse_arg("id", &id)?;
        self.service
            .remove_provider(Caller::from_header(&header), id)
            .await
    }

    #[zbus(out_args("ok", "message"))]
    async fn test_provider(
        &self,
        id: String,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(bool, String), Error> {
        let id = parse_arg("id", &id)?;
        self.service
            .test_provider(Caller::from_header(&header), id)
            .await
    }

    async fn set_privacy_mode(
        &self,
        mode: String,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), Error> {
        let mode = parse_arg("mode", &mode)?;
        self.service
            .set_privacy_mode(Caller::from_header(&header), mode)
            .await
    }

    #[zbus(property(emits_changed_signal = "const"))]
    fn version(&self) -> u32 {
        self.service.version()
    }

    #[zbus(property)]
    async fn privacy_mode(&self) -> Result<String, Error> {
        Ok(self.service.privacy_mode().await?.as_str().to_owned())
    }

    #[zbus(property)]
    async fn local_status(&self) -> Result<String, Error> {
        Ok(self.service.local_status().await?.as_str().to_owned())
    }

    #[zbus(property)]
    async fn local_model(&self) -> Result<String, Error> {
        Ok(self.service.local_model().await?.unwrap_or_default())
    }

    #[zbus(property)]
    async fn hardware_tier(&self) -> Result<String, Error> {
        Ok(self.service.hardware_tier().await?.as_str().to_owned())
    }
}

/// Client of `org.atenia.Router1`.
#[proxy(
    interface = "org.atenia.Router1",
    default_service = "org.atenia.Router1",
    default_path = "/org/atenia/Router1"
)]
pub trait Router1 {
    /// `Complete(in s task_id, in s request_json, in h stream, in a{sv} options, out s call_id)`.
    fn complete(
        &self,
        task_id: &str,
        request_json: &str,
        stream: zbus::Fd<'_>,
        options: &Dict,
    ) -> Result<String, Error>;

    /// `Cancel(in s call_id)`.
    fn cancel(&self, call_id: &str) -> Result<(), Error>;

    /// `GetRoutingDecision(in s call_id, out s routing_json)`.
    fn get_routing_decision(&self, call_id: &str) -> Result<String, Error>;

    /// `ListProviders(out a(sssb) providers)`.
    fn list_providers(&self) -> Result<Vec<WireProviderInfo>, Error>;

    /// `AddProvider(in s id, in s config_toml, in h key_fd)`.
    fn add_provider(&self, id: &str, config_toml: &str, key_fd: zbus::Fd<'_>) -> Result<(), Error>;

    /// `RemoveProvider(in s id)`.
    fn remove_provider(&self, id: &str) -> Result<(), Error>;

    /// `TestProvider(in s id, out b ok, out s message)`.
    fn test_provider(&self, id: &str) -> Result<(bool, String), Error>;

    /// `SetPrivacyMode(in s mode)`.
    fn set_privacy_mode(&self, mode: &str) -> Result<(), Error>;

    /// `Version` property.
    #[zbus(property)]
    fn version(&self) -> zbus::Result<u32>;
    /// `PrivacyMode` property.
    #[zbus(property)]
    fn privacy_mode(&self) -> zbus::Result<String>;
    /// `LocalStatus` property.
    #[zbus(property)]
    fn local_status(&self) -> zbus::Result<String>;
    /// `LocalModel` property.
    #[zbus(property)]
    fn local_model(&self) -> zbus::Result<String>;
    /// `HardwareTier` property.
    #[zbus(property)]
    fn hardware_tier(&self) -> zbus::Result<String>;
}
