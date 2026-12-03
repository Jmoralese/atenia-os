//! What an approval asks of capd (`org.atenia.Capabilities1`, ADR-0005).
//!
//! * An approved `action` decision becomes `RecordApproval` with the
//!   `check_id` and `grant_id` **bound in that decision**: nothing the
//!   answering client sends reaches capd, so approving decision A records an
//!   approval for A's check and for nothing else (threat model C29).
//! * An approved `grant` decision becomes `Issue` with the exact bytes the
//!   decision showed as `Arguments`.
//!
//! taskd reaches capd on the system bus, connecting at the first approval,
//! so a taskd started without a system bus (tests, a broken session) still
//! serves everything else.

use std::fmt::Debug;

use atenia_proto::Error;
use atenia_proto::dbus::capabilities::{Capabilities1Proxy, IssueOptions};
use atenia_proto::id::{CheckId, DecisionId, GrantId, TaskId};
use tokio::sync::OnceCell;
use zbus::Connection;

use super::Boxed;

/// The capd methods the decision flow calls.
pub trait Broker: Send + Sync + Debug + 'static {
    /// `RecordApproval(grant_id, check_id, decision_id)`.
    ///
    /// # Errors
    ///
    /// capd's error; the decision then stays pending.
    fn record_approval<'a>(
        &'a self,
        grant: &'a GrantId,
        check: &'a CheckId,
        decision: &'a DecisionId,
    ) -> Boxed<'a, Result<(), Error>>;

    /// `Issue(task_id, grant_request_json, {interactive: true})`: polkit may
    /// ask the person to authenticate for a privileged scope.
    ///
    /// # Errors
    ///
    /// capd's error; the decision then stays pending.
    fn issue<'a>(
        &'a self,
        task: &'a TaskId,
        request_json: &'a str,
    ) -> Boxed<'a, Result<GrantId, Error>>;

    /// `Revoke(grant_id, reason)`.
    ///
    /// # Errors
    ///
    /// capd's error.
    fn revoke<'a>(&'a self, grant: &'a GrantId, reason: &'a str) -> Boxed<'a, Result<(), Error>>;
}

/// The production [`Broker`]: capd on the system bus.
#[derive(Debug, Default)]
pub struct SystemBroker {
    conn: OnceCell<Connection>,
}

impl SystemBroker {
    /// A broker that connects to the system bus when it is first used.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    async fn proxy(&self) -> Result<Capabilities1Proxy<'static>, Error> {
        let conn = self
            .conn
            .get_or_try_init(Connection::system)
            .await
            .map_err(|e| Error::Unavailable(format!("the system bus: {e}")))?;
        Ok(Capabilities1Proxy::new(conn).await?)
    }
}

impl Broker for SystemBroker {
    fn record_approval<'a>(
        &'a self,
        grant: &'a GrantId,
        check: &'a CheckId,
        decision: &'a DecisionId,
    ) -> Boxed<'a, Result<(), Error>> {
        Box::pin(async move {
            self.proxy()
                .await?
                .record_approval(grant.as_str(), check.as_str(), decision.as_str())
                .await
        })
    }

    fn issue<'a>(
        &'a self,
        task: &'a TaskId,
        request_json: &'a str,
    ) -> Boxed<'a, Result<GrantId, Error>> {
        Box::pin(async move {
            let options = IssueOptions { interactive: true }.to_dict()?;
            let id = self
                .proxy()
                .await?
                .issue(task.as_str(), request_json, &options)
                .await?;
            GrantId::parse(&id).map_err(|e| {
                zbus::fdo::Error::Failed(format!("capd answered a malformed grant ID: {e}")).into()
            })
        })
    }

    fn revoke<'a>(&'a self, grant: &'a GrantId, reason: &'a str) -> Boxed<'a, Result<(), Error>> {
        Box::pin(async move { self.proxy().await?.revoke(grant.as_str(), reason).await })
    }
}
