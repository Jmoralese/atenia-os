//! routerd's side of `org.atenia.Capabilities1` (ADR-0005, threat model
//! C30, C51): before every model call routerd asks capd to check the
//! reserved tool `atenia.model` (action `call`, arguments
//! `{"provider", "model", "remote"}`) against the grant's `scope.model` and
//! budget, and after the call it charges the tokens and money used.
//!
//! The grant's `scope.model.remote` is read with `Get` (open to the
//! grant's owner, whom routerd runs as) before the policy decides, since it
//! is one of the policy's inputs.
//!
//! capd recognises routerd by its unit (`atenia-routerd.service`) from the
//! bus's `ProcessFD`; nothing here asserts an identity.

use std::fmt;

use atenia_proto::capability::{Grant, RemotePolicy, ToolId, Verdict};
use atenia_proto::catalog::Error;
use atenia_proto::dbus::capabilities::{Capabilities1Proxy, ChargeAmounts, CheckResponse};
use atenia_proto::document::Document;
use atenia_proto::id::GrantId;
use atenia_proto::label::Label;
use futures_util::future::BoxFuture;
use tokio::sync::OnceCell;

/// The action of `atenia.model`.
pub const MODEL_ACTION: &str = "call";

/// What routerd asks capd.
pub trait Capd: Send + Sync + fmt::Debug {
    /// The grant's `scope.model.remote`, read with `Get`.
    fn grant_remote(&self, grant: &GrantId) -> BoxFuture<'static, Result<RemotePolicy, Error>>;

    /// Checks a model call under `grant`.
    fn check_model(
        &self,
        grant: &GrantId,
        provider: &str,
        model: &str,
        remote: bool,
        label: Label,
    ) -> BoxFuture<'static, Result<Verdict, Error>>;

    /// Charges usage to `grant`.
    fn charge(
        &self,
        grant: &GrantId,
        amounts: ChargeAmounts,
    ) -> BoxFuture<'static, Result<(), Error>>;
}

/// The arguments of an `atenia.model` check.
#[must_use]
pub fn model_arguments(provider: &str, model: &str, remote: bool) -> String {
    serde_json::json!({"provider": provider, "model": model, "remote": remote}).to_string()
}

/// capd on the system bus, connected on first use. Clones share the
/// connection.
#[derive(Debug, Clone, Default)]
pub struct BusCapd {
    proxy: std::sync::Arc<OnceCell<Capabilities1Proxy<'static>>>,
}

impl BusCapd {
    /// A client that connects to the system bus when it is first needed.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    async fn proxy(&self) -> Result<Capabilities1Proxy<'static>, Error> {
        self.proxy
            .get_or_try_init(|| async {
                let bus = zbus::Connection::system().await.map_err(Error::ZBus)?;
                Capabilities1Proxy::new(&bus).await.map_err(Error::ZBus)
            })
            .await
            .cloned()
    }
}

impl Capd for BusCapd {
    fn grant_remote(&self, grant: &GrantId) -> BoxFuture<'static, Result<RemotePolicy, Error>> {
        let this = self.clone();
        let grant = grant.to_string();
        Box::pin(async move {
            let proxy = this.proxy().await?;
            let json = proxy.get(&grant).await?;
            let grant = Grant::from_json(&json).map_err(|_| {
                Error::Unavailable("capd returned a grant routerd cannot read".into())
            })?;
            Ok(grant.scope.model.remote)
        })
    }

    fn check_model(
        &self,
        grant: &GrantId,
        provider: &str,
        model: &str,
        remote: bool,
        label: Label,
    ) -> BoxFuture<'static, Result<Verdict, Error>> {
        let this = self.clone();
        let grant = grant.to_string();
        let arguments = model_arguments(provider, model, remote);
        Box::pin(async move {
            let proxy = this.proxy().await?;
            let wire = proxy
                .check(
                    &grant,
                    ToolId::MODEL,
                    MODEL_ACTION,
                    &arguments,
                    &label.to_wire(),
                )
                .await?;
            Ok(CheckResponse::from_wire(&wire)?.verdict)
        })
    }

    fn charge(
        &self,
        grant: &GrantId,
        amounts: ChargeAmounts,
    ) -> BoxFuture<'static, Result<(), Error>> {
        let this = self.clone();
        let grant = grant.to_string();
        Box::pin(async move {
            let proxy = this.proxy().await?;
            proxy.charge(&grant, &amounts.to_wire()).await
        })
    }
}
