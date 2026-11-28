//! The router: one model call from request to stream (ADR-0007; threat
//! model C30, C50, C51, C52).
//!
//! [`Router::complete`] validates the request, asks the policy table where
//! the call goes, asks capd to check `atenia.model` for that route and only
//! then returns the call's ID; the call runs in its own task and writes its
//! events to the caller's stream as JSON Lines ([`ModelEvent`]).
//!
//! * **Local** calls are buffered: the answer is checked
//!   ([`crate::selfcheck`]) before any of it reaches the stream. A failed
//!   answer is retried once; a second failure (or a failing local runtime)
//!   asks the table again with [`Stage::LocalFailed`], which escalates to the
//!   remote provider, asks for an `escalation` decision, or refuses.
//! * **Remote** calls are streamed as they arrive, without a self-check.
//! * capd is asked before every provider call, the retry and the
//!   escalation included, and every call that reported usage is charged
//!   (tokens, and money from the provider's dated price table).
//! * Every decision is written to the stream as a `routing` event (taskd
//!   records it in the task's trace, the durable record), logged to the
//!   journal as fields only, never content, and kept in memory for
//!   `GetRoutingDecision`: best effort, the last [`MAX_RECORDS`] calls since
//!   routerd started.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use atenia_common::config::{ConfigLayers, Layer};
use atenia_common::credentials::Secret;
use atenia_proto::capability::{Money, RemotePolicy, Verdict};
use atenia_proto::catalog::{Code, Error};
use atenia_proto::dbus::capabilities::ChargeAmounts;
use atenia_proto::dbus::router::ProviderInfo;
use atenia_proto::id::{CallId, TaskId};
use atenia_proto::label::{Confidentiality, Label};
use atenia_proto::model::{
    AdapterKind, ContentBlock, Limits, Message, ModelEvent, ModelRequest, Role, StopReason,
};
use atenia_proto::routing::{
    CallUsage, LocalStatus, PrivacyMode, ProviderId, RoutingDecision, RoutingInputs, RoutingOutcome,
};
use atenia_proto::task::TaskClass;
use futures_util::StreamExt;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::{oneshot, watch};

use crate::capd::Capd;
use crate::config::{self, ModeFile, PROVIDERS_DIR, ProviderEntry, RouterConfig};
use crate::egress::EgressGate;
use crate::http::{GuardedTransport, Transport};
use crate::ids::new_call_id;
use crate::keys::{KeyError, KeyStore};
use crate::local::LocalRuntime;
use crate::policy::{self, PolicyInputs, Route, Stage};
use crate::provider::anthropic::Anthropic;
use crate::provider::openai::{Flavour, OpenAiCompatible};
use crate::provider::{EventStream, Provider, ProviderError, ProviderEvent};
use crate::selfcheck::{self, Answer};

/// How many routing decisions are kept, in memory, for
/// `GetRoutingDecision`. They do not survive a restart of routerd; the
/// durable record is the `routing` event in the task's trace.
pub const MAX_RECORDS: usize = 10_000;

/// How long writing one event to the caller's stream may take. A caller
/// that stops reading ends its call.
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// How long `TestProvider` may take.
pub const TEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Attempts at the local model before the call escalates: the first and
/// one retry (ADR-0007).
pub const LOCAL_ATTEMPTS: usize = 2;

/// The provider name capd sees for the local model.
pub const LOCAL_PROVIDER: &str = "local";

/// Where a call's events go.
pub type EventWriter = Box<dyn AsyncWrite + Send + Unpin>;

/// What the router is built from.
#[derive(Debug)]
pub struct RouterParts {
    /// `routerd.toml`.
    pub config: RouterConfig,
    /// The configuration layers, for the `providers` directory.
    pub layers: ConfigLayers,
    /// The person's configuration directory (`$XDG_CONFIG_HOME/atenia`),
    /// where `AddProvider` writes; `None` makes providers read-only.
    pub user_config_dir: Option<PathBuf>,
    /// Where the person's privacy mode is kept; `None` keeps it in memory.
    pub mode_file: Option<ModeFile>,
    /// The provider keys.
    pub keys: Arc<dyn KeyStore>,
    /// The local model.
    pub local: Arc<dyn LocalRuntime>,
    /// capd.
    pub capd: Arc<dyn Capd>,
    /// The HTTPS transport for remote providers. The router puts it behind
    /// its egress gate.
    pub transport: Arc<dyn Transport>,
}

/// The router. Clones share everything.
#[derive(Debug, Clone)]
pub struct Router {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    config: RouterConfig,
    layers: ConfigLayers,
    user_config_dir: Option<PathBuf>,
    mode_file: Option<ModeFile>,
    mode: watch::Sender<PrivacyMode>,
    keys: Arc<dyn KeyStore>,
    local: Arc<dyn LocalRuntime>,
    capd: Arc<dyn Capd>,
    gate: Arc<EgressGate>,
    transport: Arc<dyn Transport>,
    providers: RwLock<Vec<ProviderEntry>>,
    records: Mutex<Records>,
    running: Mutex<HashMap<CallId, oneshot::Sender<()>>>,
}

#[derive(Debug, Default)]
struct Records {
    by_id: HashMap<CallId, RoutingDecision>,
    order: VecDeque<CallId>,
}

impl Records {
    fn put(&mut self, decision: RoutingDecision) {
        let id = decision.call_id.clone();
        if self.by_id.insert(id.clone(), decision).is_none() {
            self.order.push_back(id);
            while self.order.len() > MAX_RECORDS {
                if let Some(old) = self.order.pop_front() {
                    self.by_id.remove(&old);
                }
            }
        }
    }
}

/// The remote provider a call may use.
#[derive(Debug, Clone)]
struct RemoteChoice {
    entry: ProviderEntry,
    model: String,
    provider: Arc<dyn Provider>,
}

/// One call while it runs.
#[derive(Debug)]
struct Call {
    request: ModelRequest,
    remote: Option<RemoteChoice>,
    inputs: PolicyInputs,
    decision: RoutingDecision,
    usage: CallUsage,
}

/// Why a running call stopped early.
#[derive(Debug)]
enum Stop {
    /// The call failed; an `error` event says why.
    Fail(Code, String),
    /// The caller's stream is gone or stuck; nothing more can be written.
    Reader,
}

impl From<Error> for Stop {
    fn from(e: Error) -> Self {
        Self::Fail(e.code().unwrap_or(Code::Unavailable), e.to_string())
    }
}

/// The stricter of two privacy modes.
#[must_use]
pub fn stricter(a: PrivacyMode, b: Option<PrivacyMode>) -> PrivacyMode {
    match b {
        Some(b) if b.is_at_least_as_strict_as(a) => b,
        _ => a,
    }
}

/// The error a refusal of the policy table returns.
fn refusal(code: Code, rule: &str) -> Error {
    let message = format!("no route for this call (rule {rule})");
    Error::from_code(code, message.clone()).unwrap_or(Error::Unavailable(message))
}

/// The error a `deny` of capd returns.
fn denial(reason: Code) -> Error {
    let message = format!("capd refused the model call: {}", reason.name());
    match reason {
        Code::BudgetExhausted => Error::BudgetExhausted(message),
        Code::Expired => Error::Expired(message),
        Code::Revoked => Error::Revoked(message),
        Code::AccessDenied => Error::AccessDenied(message),
        _ => Error::PolicyDenied(message),
    }
}

/// The estimated cost of `input` and `output` tokens at a price in
/// millionths per million tokens, rounded up.
#[must_use]
pub fn cost_micros(input: u64, output: u64, input_price: u64, output_price: u64) -> u64 {
    // Each product fits in u128; their sum may not.
    let total = (u128::from(input) * u128::from(input_price))
        .saturating_add(u128::from(output) * u128::from(output_price));
    u64::try_from(total.div_ceil(1_000_000)).unwrap_or(u64::MAX)
}

/// The journal record of a decision: labels, states and IDs only.
fn journal(d: &RoutingDecision) {
    tracing::info!(
        atenia_call = %d.call_id,
        atenia_task = %d.task_id,
        mode = %d.mode,
        rule = %d.rule,
        outcome = %d.outcome,
        class = %d.inputs.class,
        confidentiality = %d.inputs.confidentiality,
        remote = %d.inputs.remote,
        local_status = %d.inputs.local_status,
        provider = d.provider.as_ref().map(ProviderId::as_str),
        model = d.model.as_deref(),
        escalation = d.escalation.map(atenia_proto::routing::EscalationReason::as_str),
        escalation_decision = d.escalation_decision.as_ref().map(ToString::to_string),
        input_tokens = d.usage.as_ref().map(|u| u.input_tokens),
        output_tokens = d.usage.as_ref().map(|u| u.output_tokens),
        cost_micros = d.usage.as_ref().and_then(|u| u.estimated_cost.as_ref()).map(|c| c.micros),
        "routing decision"
    );
}

/// The caller's stream.
struct Sink {
    out: EventWriter,
}

impl Sink {
    async fn send(&mut self, event: &ModelEvent) -> Result<(), Stop> {
        let line = event
            .to_line()
            .map_err(|_| Stop::Fail(Code::Internal, "an event cannot be encoded".into()))?;
        let write = async {
            self.out.write_all(line.as_bytes()).await?;
            self.out.flush().await
        };
        match tokio::time::timeout(WRITE_TIMEOUT, write).await {
            Ok(Ok(())) => Ok(()),
            _ => Err(Stop::Reader),
        }
    }
}

/// How long a provider may send nothing before its call fails.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(120);

const IDLE: ProviderError = ProviderError::Protocol("the provider sent nothing for 120 s");

/// `future`, failing after [`IDLE_TIMEOUT`].
async fn idle<T>(future: impl Future<Output = T>) -> Result<T, ProviderError> {
    tokio::time::timeout(IDLE_TIMEOUT, future)
        .await
        .map_err(|_| IDLE)
}

/// The next event of `stream`, failing after [`IDLE_TIMEOUT`] of silence.
async fn next_event(stream: &mut EventStream) -> Option<Result<ProviderEvent, ProviderError>> {
    idle(stream.next()).await.unwrap_or(Some(Err(IDLE)))
}

fn provider_failure(e: &ProviderError) -> Stop {
    Stop::Fail(Code::ProviderError, e.to_string())
}

impl Router {
    /// Builds the router and reads the provider definitions.
    ///
    /// # Errors
    ///
    /// When the `providers` directories cannot be listed.
    pub fn new(parts: RouterParts) -> Result<Self, atenia_common::config::ConfigError> {
        let mode = parts
            .mode_file
            .as_ref()
            .and_then(ModeFile::read)
            .unwrap_or(parts.config.privacy_mode);
        let gate = Arc::new(EgressGate::closed());
        let transport: Arc<dyn Transport> =
            Arc::new(GuardedTransport::new(Arc::clone(&gate), parts.transport));
        let providers = config::load_providers(&parts.layers)?;
        let router = Self {
            inner: Arc::new(Inner {
                config: parts.config,
                layers: parts.layers,
                user_config_dir: parts.user_config_dir,
                mode_file: parts.mode_file,
                mode: watch::Sender::new(mode),
                keys: parts.keys,
                local: parts.local,
                capd: parts.capd,
                gate,
                transport,
                providers: RwLock::new(providers),
                records: Mutex::default(),
                running: Mutex::default(),
            }),
        };
        router.open_gate();
        Ok(router)
    }

    /// Sets the egress gate from the mode and the providers (C50): closed
    /// under `local-only`, otherwise open to the providers' origins only.
    fn open_gate(&self) {
        let providers = self
            .inner
            .providers
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        self.inner.gate.set(
            self.privacy_mode() != PrivacyMode::LocalOnly,
            providers.iter().map(|p| &p.base_url),
        );
    }

    /// The person's privacy mode.
    #[must_use]
    pub fn privacy_mode(&self) -> PrivacyMode {
        *self.inner.mode.borrow()
    }

    /// Changes of the privacy mode, for `PropertiesChanged`.
    #[must_use]
    pub fn watch_mode(&self) -> watch::Receiver<PrivacyMode> {
        self.inner.mode.subscribe()
    }

    /// Sets and keeps the person's privacy mode; it applies to new calls.
    ///
    /// # Errors
    ///
    /// [`Error::Unavailable`] when it cannot be kept.
    pub fn set_privacy_mode(&self, mode: PrivacyMode) -> Result<(), Error> {
        if let Some(file) = &self.inner.mode_file {
            file.write(mode)
                .map_err(|e| Error::Unavailable(format!("cannot keep the privacy mode: {e}")))?;
        }
        self.inner.mode.send_replace(mode);
        self.open_gate();
        tracing::info!(mode = %mode, "privacy mode set");
        Ok(())
    }

    /// The local runtime's health.
    pub async fn local_status(&self) -> LocalStatus {
        self.inner.local.status().await
    }

    /// The local model while it is ready.
    pub async fn local_model(&self) -> Option<String> {
        (self.local_status().await == LocalStatus::Ready)
            .then(|| self.inner.local.model().to_owned())
    }

    /// The stored decision of `call_id`.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`].
    pub fn routing_decision(&self, call_id: &CallId) -> Result<RoutingDecision, Error> {
        self.inner
            .records
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .by_id
            .get(call_id)
            .cloned()
            .ok_or_else(|| Error::NotFound(format!("no routing decision for call {call_id}")))
    }

    /// Stops a running call; its stream ends with `error` `cancelled`.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] when the call is not running.
    pub fn cancel(&self, call_id: &CallId) -> Result<(), Error> {
        let sender = self
            .inner
            .running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(call_id);
        match sender {
            Some(sender) => {
                let _ = sender.send(());
                Ok(())
            }
            None => Err(Error::NotFound(format!("call {call_id} is not running"))),
        }
    }

    fn store(&self, decision: &RoutingDecision) {
        journal(decision);
        self.inner
            .records
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .put(decision.clone());
    }

    fn adapter(&self, entry: &ProviderEntry) -> Arc<dyn Provider> {
        let transport = Arc::clone(&self.inner.transport);
        match entry.config.adapter {
            AdapterKind::OpenAiCompatible => Arc::new(OpenAiCompatible::new(
                entry.base_url.clone(),
                Flavour::Remote,
                transport,
            )),
            AdapterKind::Anthropic => Arc::new(Anthropic::new(entry.base_url.clone(), transport)),
        }
    }

    /// The remote provider and model to use: `[remote] provider` if it has
    /// a key, otherwise the first provider by ID that has one; `[remote]
    /// model` if that provider offers it, otherwise its first model.
    fn remote_choice(&self) -> Option<RemoteChoice> {
        let providers = self
            .inner
            .providers
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let wanted = self.inner.config.remote.provider.as_ref();
        let entry = match wanted {
            Some(id) => providers.iter().find(|p| &p.id == id),
            None => providers.iter().find(|p| self.inner.keys.has(&p.id)),
        }
        .filter(|p| self.inner.keys.has(&p.id))?
        .clone();
        drop(providers);
        let model = self
            .inner
            .config
            .remote
            .model
            .clone()
            .filter(|m| entry.config.models.contains(m))
            .or_else(|| entry.config.models.first().cloned())?;
        let provider = self.adapter(&entry);
        Some(RemoteChoice {
            entry,
            model,
            provider,
        })
    }

    /// Routes one model call and starts it. Returns once the route is
    /// decided and capd allowed it; the events go to `out`.
    ///
    /// # Errors
    ///
    /// `InvalidArgument` for a request that breaks its rules or a
    /// `response_schema` the self-check cannot check; `PolicyDenied`,
    /// `Unavailable` when no route exists; capd's refusal
    /// (`BudgetExhausted`, `Expired`, `Revoked`, `AccessDenied`,
    /// `PolicyDenied`) or `Unavailable` when capd cannot be asked.
    pub async fn complete(
        &self,
        task_id: TaskId,
        request: ModelRequest,
        out: EventWriter,
        deadline: Option<Duration>,
    ) -> Result<CallId, Error> {
        request.validate().map_err(Error::invalid)?;
        if let Some(schema) = &request.response_schema {
            selfcheck::check_schema(schema).map_err(Error::invalid)?;
        }
        let call_id = new_call_id().map_err(|e| Error::Unavailable(e.to_string()))?;
        let mode = stricter(self.privacy_mode(), request.privacy_mode);
        let remote = match &request.grant_id {
            Some(grant) => self.inner.capd.grant_remote(grant).await?,
            // Without a grant (planning, before the person approved one)
            // there is nothing to check remote use against: local only.
            None => RemotePolicy::Deny,
        };
        let local_status = self.local_status().await;
        let remote_choice = if mode == PrivacyMode::LocalOnly {
            None
        } else {
            self.remote_choice()
        };
        let inputs = PolicyInputs {
            mode,
            confidentiality: request.confidentiality(),
            remote,
            local_status,
            remote_available: remote_choice.is_some(),
            remote_preferred: self.inner.config.remote_preferred.contains(&request.class),
            escalation_approved: request.escalation_decision.is_some(),
            stage: Stage::Initial,
        };
        let decision = RoutingDecision {
            call_id: call_id.clone(),
            task_id,
            mode,
            rule: String::new(),
            inputs: RoutingInputs {
                class: request.class,
                confidentiality: inputs.confidentiality,
                remote,
                local_status,
            },
            outcome: RoutingOutcome::Refused,
            provider: None,
            model: None,
            escalation: None,
            escalation_decision: None,
            usage: None,
        };
        let mut call = Call {
            request,
            remote: remote_choice,
            inputs,
            decision,
            usage: CallUsage {
                input_tokens: 0,
                output_tokens: 0,
                estimated_cost: None,
            },
        };
        let route = self.decide(&mut call);
        match route {
            Route::Refused(code) => {
                self.store(&call.decision);
                return Err(refusal(code, &call.decision.rule));
            }
            Route::Local | Route::Remote { .. } => {
                if let Err(e) = self.authorize(&call, route).await {
                    call.decision.rule = "capd.refused".into();
                    call.decision.outcome = RoutingOutcome::Refused;
                    self.store(&call.decision);
                    return Err(e);
                }
            }
            Route::NeedsDecision { .. } => {}
        }
        self.store(&call.decision);
        let (cancel, cancelled) = oneshot::channel();
        self.inner
            .running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(call_id.clone(), cancel);
        let router = self.clone();
        tokio::spawn(async move { router.run(call, route, out, cancelled, deadline).await });
        Ok(call_id)
    }

    /// Asks the table with the call's inputs and writes the answer into
    /// its decision.
    fn decide(&self, call: &mut Call) -> Route {
        let (rule, route) = policy::decide(&call.inputs);
        let d = &mut call.decision;
        d.rule = rule.id.to_owned();
        d.provider = None;
        d.model = None;
        d.escalation = None;
        d.escalation_decision = None;
        match route {
            Route::Local => {
                d.outcome = RoutingOutcome::Local;
                d.model = Some(self.inner.local.model().to_owned());
            }
            Route::Remote { escalation } => {
                d.outcome = RoutingOutcome::Remote;
                d.escalation = escalation;
                if let Some(remote) = &call.remote {
                    d.provider = Some(remote.entry.id.clone());
                    d.model = Some(remote.model.clone());
                }
                if call.inputs.mode == PrivacyMode::PreferLocal
                    && call.inputs.confidentiality == Confidentiality::Private
                {
                    d.escalation_decision
                        .clone_from(&call.request.escalation_decision);
                }
            }
            Route::NeedsDecision { escalation } => {
                d.outcome = RoutingOutcome::NeedsDecision;
                d.escalation = Some(escalation);
            }
            Route::Refused(_) => d.outcome = RoutingOutcome::Refused,
        }
        route
    }

    /// Asks capd to check `atenia.model` for `route` (C51). A call without
    /// a grant may only go local, unchecked.
    async fn authorize(&self, call: &Call, route: Route) -> Result<(), Error> {
        let (provider, model, remote) = match (route, &call.remote) {
            (Route::Local, _) => (LOCAL_PROVIDER, self.inner.local.model(), false),
            (Route::Remote { .. }, Some(r)) => (r.entry.id.as_str(), r.model.as_str(), true),
            _ => return Err(Error::Unavailable("no provider for this route".into())),
        };
        let Some(grant) = &call.request.grant_id else {
            return if remote {
                Err(Error::PolicyDenied("a remote call needs a grant".into()))
            } else {
                Ok(())
            };
        };
        let verdict = self
            .inner
            .capd
            .check_model(grant, provider, model, remote, call.request.label())
            .await?;
        match verdict {
            Verdict::Allow { .. } => Ok(()),
            Verdict::Deny { reason } => Err(denial(reason)),
            Verdict::NeedsDecision { .. } => Err(Error::PolicyDenied(
                "capd asks for a decision about this model call".into(),
            )),
        }
    }

    /// Charges usage to the grant (C30) and adds it to the call's total.
    async fn charge(&self, call: &mut Call, input: u64, output: u64, cost: Option<Money>) {
        call.usage.input_tokens = call.usage.input_tokens.saturating_add(input);
        call.usage.output_tokens = call.usage.output_tokens.saturating_add(output);
        let money = cost.as_ref().map_or(0, |c| c.micros);
        if let Some(cost) = cost {
            call.usage.estimated_cost = Some(match call.usage.estimated_cost.take() {
                Some(mut total) => {
                    total.micros = total.micros.saturating_add(cost.micros);
                    total
                }
                None => cost,
            });
        }
        let Some(grant) = &call.request.grant_id else {
            return;
        };
        let amounts = ChargeAmounts {
            input_tokens: input,
            output_tokens: output,
            money_micros: money,
        };
        if let Err(error) = self.inner.capd.charge(grant, amounts).await {
            tracing::warn!(atenia_call = %call.decision.call_id, %error, "cannot charge a model call");
        }
    }

    async fn run(
        self,
        mut call: Call,
        route: Route,
        out: EventWriter,
        cancelled: oneshot::Receiver<()>,
        deadline: Option<Duration>,
    ) {
        let mut sink = Sink { out };
        let result = {
            let execute = self.execute(&mut call, route, &mut sink);
            let deadline = async {
                match deadline {
                    Some(d) => tokio::time::sleep(d).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                result = execute => result,
                Ok(()) = cancelled => Err(Stop::Fail(Code::Cancelled, "the call was cancelled".into())),
                () = deadline => Err(Stop::Fail(Code::WallTimeExceeded, "the call's deadline passed".into())),
            }
        };
        if let Err(Stop::Fail(code, message)) = &result {
            let _ = sink
                .send(&ModelEvent::Error {
                    code: *code,
                    message: message.clone(),
                })
                .await;
        }
        let call_id = call.decision.call_id.clone();
        self.inner
            .running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&call_id);
        if call.usage.input_tokens > 0 || call.usage.output_tokens > 0 {
            call.decision.usage = Some(call.usage.clone());
            self.store(&call.decision);
        }
        match result {
            Ok(()) => tracing::debug!(atenia_call = %call_id, "model call finished"),
            Err(Stop::Fail(code, _)) => {
                tracing::info!(atenia_call = %call_id, code = code.name(), "model call failed");
            }
            Err(Stop::Reader) => {
                tracing::info!(atenia_call = %call_id, "the caller stopped reading; call ended");
            }
        }
    }

    async fn execute(&self, call: &mut Call, route: Route, sink: &mut Sink) -> Result<(), Stop> {
        sink.send(&ModelEvent::Routing {
            decision: call.decision.clone(),
        })
        .await?;
        match route {
            Route::Local => self.run_local(call, sink).await,
            Route::Remote { .. } => self.run_remote(call, sink).await,
            Route::NeedsDecision { .. } => {
                sink.send(&ModelEvent::Done {
                    stop_reason: StopReason::NeedsDecision,
                })
                .await
            }
            Route::Refused(code) => Err(Stop::Fail(code, "no route for this call".into())),
        }
    }

    /// One buffered attempt at the local model.
    async fn local_attempt(&self, call: &Call) -> Result<Vec<ProviderEvent>, ProviderError> {
        let provider = self.inner.local.provider();
        let started = provider.call(self.inner.local.model(), &call.request, None);
        let mut stream = idle(started).await??;
        let mut events = Vec::new();
        while let Some(event) = next_event(&mut stream).await {
            events.push(event?);
        }
        Ok(events)
    }

    async fn run_local(&self, call: &mut Call, sink: &mut Sink) -> Result<(), Stop> {
        for attempt in 0..LOCAL_ATTEMPTS {
            if attempt > 0 {
                self.authorize(call, Route::Local).await?;
            }
            let events = match self.local_attempt(call).await {
                Ok(events) => events,
                Err(error) => {
                    tracing::info!(atenia_call = %call.decision.call_id, attempt, %error, "local attempt failed");
                    continue;
                }
            };
            let mut answer = Answer {
                text: String::new(),
                tool_names: Vec::new(),
                stop: StopReason::EndTurn,
            };
            for event in &events {
                match event {
                    ProviderEvent::Text { text } => answer.text.push_str(text),
                    ProviderEvent::ToolCall { name, .. } => answer.tool_names.push(name.clone()),
                    ProviderEvent::Usage {
                        input_tokens,
                        output_tokens,
                    } => self.charge(call, *input_tokens, *output_tokens, None).await,
                    ProviderEvent::Stop { reason } => answer.stop = *reason,
                }
            }
            match selfcheck::check(&call.request, &answer) {
                Ok(()) => return self.relay(call, events, sink).await,
                Err(failure) => {
                    tracing::info!(atenia_call = %call.decision.call_id, attempt, %failure, "local answer failed its self-check");
                }
            }
        }
        call.inputs.stage = Stage::LocalFailed;
        let route = self.decide(call);
        if matches!(route, Route::Remote { .. })
            && let Err(e) = self.authorize(call, route).await
        {
            call.decision.rule = "capd.refused".into();
            call.decision.outcome = RoutingOutcome::Refused;
            self.store(&call.decision);
            sink.send(&ModelEvent::Routing {
                decision: call.decision.clone(),
            })
            .await?;
            return Err(e.into());
        }
        self.store(&call.decision);
        sink.send(&ModelEvent::Routing {
            decision: call.decision.clone(),
        })
        .await?;
        match route {
            Route::Remote { .. } => self.run_remote(call, sink).await,
            Route::NeedsDecision { .. } => {
                sink.send(&ModelEvent::Done {
                    stop_reason: StopReason::NeedsDecision,
                })
                .await
            }
            Route::Refused(code) => Err(Stop::Fail(
                code,
                "the local model could not answer and no other route is allowed".into(),
            )),
            // The table never answers local after a local failure.
            Route::Local => Err(Stop::Fail(Code::Internal, "no route for this call".into())),
        }
    }

    /// Writes a checked local answer to the stream.
    async fn relay(
        &self,
        call: &Call,
        events: Vec<ProviderEvent>,
        sink: &mut Sink,
    ) -> Result<(), Stop> {
        let mut stop = StopReason::EndTurn;
        for event in events {
            match event {
                ProviderEvent::Text { text } => sink.send(&ModelEvent::Delta { text }).await?,
                ProviderEvent::ToolCall {
                    id,
                    name,
                    arguments,
                } => {
                    sink.send(&ModelEvent::ToolCall {
                        id,
                        name,
                        arguments,
                    })
                    .await?;
                }
                ProviderEvent::Usage { .. } => {}
                ProviderEvent::Stop { reason } => stop = reason,
            }
        }
        sink.send(&ModelEvent::Usage {
            usage: call.usage.clone(),
        })
        .await?;
        sink.send(&ModelEvent::Done { stop_reason: stop }).await
    }

    async fn run_remote(&self, call: &mut Call, sink: &mut Sink) -> Result<(), Stop> {
        let Some(remote) = call.remote.clone() else {
            return Err(Stop::Fail(
                Code::Unavailable,
                "no remote provider is configured".into(),
            ));
        };
        let key = self.inner.keys.load(&remote.entry.id).await.map_err(|e| {
            tracing::warn!(provider = remote.entry.id.as_str(), error = %e, "cannot load a provider key");
            Stop::Fail(Code::ProviderError, "the provider key cannot be loaded".into())
        })?;
        let started = remote
            .provider
            .call(&remote.model, &call.request, Some(&key));
        drop(key);
        let mut stream = idle(started)
            .await
            .and_then(|r| r)
            .map_err(|e| provider_failure(&e))?;
        let mut stop = None;
        let mut usage = None;
        while let Some(event) = next_event(&mut stream).await {
            match event.map_err(|e| provider_failure(&e))? {
                ProviderEvent::Text { text } => sink.send(&ModelEvent::Delta { text }).await?,
                ProviderEvent::ToolCall {
                    id,
                    name,
                    arguments,
                } => {
                    sink.send(&ModelEvent::ToolCall {
                        id,
                        name,
                        arguments,
                    })
                    .await?;
                }
                ProviderEvent::Usage {
                    input_tokens,
                    output_tokens,
                } => usage = Some((input_tokens, output_tokens)),
                ProviderEvent::Stop { reason } => stop = Some(reason),
            }
        }
        if let Some((input, output)) = usage {
            let prices = &remote.entry.config.prices;
            let cost = remote.entry.config.price(&remote.model).map(|p| Money {
                micros: cost_micros(
                    input,
                    output,
                    p.input_micros_per_mtok,
                    p.output_micros_per_mtok,
                ),
                currency: prices.currency.clone(),
            });
            self.charge(call, input, output, cost).await;
        }
        sink.send(&ModelEvent::Usage {
            usage: call.usage.clone(),
        })
        .await?;
        sink.send(&ModelEvent::Done {
            stop_reason: stop.unwrap_or(StopReason::EndTurn),
        })
        .await
    }

    /// The configured providers, without keys.
    #[must_use]
    pub fn list_providers(&self) -> Vec<ProviderInfo> {
        self.inner
            .providers
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|p| ProviderInfo {
                id: p.id.clone(),
                adapter: p.config.adapter.as_str().to_owned(),
                base_url: p.base_url.to_string(),
                has_credential: self.inner.keys.has(&p.id),
            })
            .collect()
    }

    fn reload(&self) -> Result<(), Error> {
        let providers = config::load_providers(&self.inner.layers)
            .map_err(|e| Error::Unavailable(format!("cannot read the providers: {e}")))?;
        *self
            .inner
            .providers
            .write()
            .unwrap_or_else(PoisonError::into_inner) = providers;
        self.open_gate();
        Ok(())
    }

    fn user_provider_file(&self, id: &ProviderId) -> Result<PathBuf, Error> {
        self.inner
            .user_config_dir
            .as_ref()
            .map(|d| d.join(PROVIDERS_DIR).join(format!("{id}.toml")))
            .ok_or_else(|| Error::Unavailable("providers are read-only here".into()))
    }

    /// Adds or replaces a provider: stores `key` encrypted, then writes the
    /// definition in the person's configuration layer.
    ///
    /// # Errors
    ///
    /// `InvalidArgument` for a definition that is not valid (unknown
    /// adapter, non-HTTPS base URL, ...); `Unavailable` when the key or the
    /// definition cannot be stored.
    pub async fn add_provider(
        &self,
        id: ProviderId,
        config_toml: &str,
        key: Secret,
    ) -> Result<(), Error> {
        config::parse_provider(config_toml).map_err(Error::invalid)?;
        let path = self.user_provider_file(&id)?;
        self.inner
            .keys
            .store(&id, key)
            .await
            .map_err(|e| Error::Unavailable(format!("cannot store the key: {e}")))?;
        write_private(&path, config_toml.as_bytes())
            .map_err(|e| Error::Unavailable(format!("cannot store the provider: {e}")))?;
        self.reload()?;
        tracing::info!(provider = id.as_str(), "provider added");
        Ok(())
    }

    /// Removes a provider and its key. A provider a lower layer defines is
    /// masked in the person's layer.
    ///
    /// # Errors
    ///
    /// `NotFound` for an unknown provider; `Unavailable` when a file cannot
    /// be changed.
    pub fn remove_provider(&self, id: &ProviderId) -> Result<(), Error> {
        let known = self
            .inner
            .providers
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|p| &p.id == id)
            .map(|p| p.layer);
        if known.is_none() && !self.inner.keys.has(id) {
            return Err(Error::NotFound(format!("no provider {id}")));
        }
        self.inner
            .keys
            .remove(id)
            .map_err(|e| Error::Unavailable(e.to_string()))?;
        if let Some(layer) = known {
            let path = self.user_provider_file(id)?;
            if layer == Layer::User {
                std::fs::remove_file(&path)
                    .map_err(|e| Error::Unavailable(format!("cannot remove the provider: {e}")))?;
            }
            self.reload()?;
            let still = self
                .inner
                .providers
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .any(|p| &p.id == id);
            if still {
                write_private(&path, b"")
                    .map_err(|e| Error::Unavailable(format!("cannot mask the provider: {e}")))?;
                self.reload()?;
            }
        }
        tracing::info!(provider = id.as_str(), "provider removed");
        Ok(())
    }

    /// Sends a minimal request (one public message, one output token) to
    /// check the key and the base URL. The message never holds the key or
    /// a response body.
    ///
    /// # Errors
    ///
    /// `PolicyDenied` under `local-only`; `NotFound` for an unknown
    /// provider.
    pub async fn test_provider(&self, id: &ProviderId) -> Result<(bool, String), Error> {
        if self.privacy_mode() == PrivacyMode::LocalOnly {
            return Err(Error::PolicyDenied(
                "local-only: no remote provider is contacted".into(),
            ));
        }
        let entry = self
            .inner
            .providers
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|p| &p.id == id)
            .cloned()
            .ok_or_else(|| Error::NotFound(format!("no provider {id}")))?;
        let key = match self.inner.keys.load(id).await {
            Ok(key) => key,
            Err(KeyError::NotFound) => return Ok((false, "no key is stored".into())),
            Err(e) => return Ok((false, format!("the key cannot be loaded: {e}"))),
        };
        let Some(model) = entry.config.models.first() else {
            return Ok((false, "the provider has no model".into()));
        };
        let request = ModelRequest {
            class: TaskClass::Classify,
            messages: vec![Message {
                role: Role::User,
                content: vec![ContentBlock::Text {
                    text: "ping".into(),
                }],
                label: Label::USER_PUBLIC,
            }],
            tools: Vec::new(),
            response_schema: None,
            limits: Limits {
                max_output_tokens: 1,
            },
            grant_id: None,
            privacy_mode: None,
            escalation_decision: None,
        };
        let provider = self.adapter(&entry);
        let started = provider.call(model, &request, Some(&key));
        drop(key);
        let attempt = async {
            let mut stream = started.await?;
            while let Some(event) = stream.next().await {
                event?;
            }
            Ok::<(), ProviderError>(())
        };
        let result = match tokio::time::timeout(TEST_TIMEOUT, attempt).await {
            Ok(Ok(())) => (true, "the provider answered".into()),
            Ok(Err(e)) => (false, e.to_string()),
            Err(_) => (false, "the provider did not answer in time".into()),
        };
        tracing::info!(provider = id.as_str(), ok = result.0, "provider tested");
        Ok(result)
    }
}

/// Writes `bytes` to `path` with mode `0600`, replacing it atomically.
fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("toml.tmp");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::{cost_micros, stricter};
    use atenia_proto::routing::PrivacyMode::{LocalOnly, PreferLocal, PreferRemote};

    #[test]
    fn cost_rounds_up_and_never_overflows() {
        assert_eq!(cost_micros(0, 0, 3_000_000, 15_000_000), 0);
        assert_eq!(cost_micros(1, 0, 3_000_000, 15_000_000), 3);
        assert_eq!(cost_micros(1, 0, 1, 1), 1);
        assert_eq!(
            cost_micros(1_000_000, 1_000_000, 3_000_000, 15_000_000),
            18_000_000
        );
        assert_eq!(
            cost_micros(u64::MAX, u64::MAX, u64::MAX, u64::MAX),
            u64::MAX
        );
    }

    #[test]
    fn a_task_can_only_tighten_the_mode() {
        assert_eq!(stricter(PreferRemote, Some(LocalOnly)), LocalOnly);
        assert_eq!(stricter(LocalOnly, Some(PreferRemote)), LocalOnly);
        assert_eq!(stricter(PreferLocal, None), PreferLocal);
        assert_eq!(stricter(PreferLocal, Some(PreferRemote)), PreferLocal);
    }
}
