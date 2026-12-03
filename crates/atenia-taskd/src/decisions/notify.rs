//! The desktop notification of a new decision, through
//! `org.freedesktop.Notifications` on the session bus (Desktop
//! Notifications Specification 1.2).
//!
//! Notifications can appear on a locked screen and in a notification
//! history that other programs read, so the text is the same fixed sentence
//! for every decision (Decisions1, threat model C42): it names no task, tool,
//! argument, path, host or provider, and no part of it comes from a model.
//! The person opens the shell or `atenia-ctl` to see what is asked.

use std::collections::HashMap;
use std::fmt::Debug;
use std::time::Duration;

use zbus::{Connection, proxy};

use super::Boxed;

/// The application name of every notification.
pub const APP_NAME: &str = "AtenIA";
/// The summary of every notification.
pub const SUMMARY: &str = "A task needs your decision";
/// The body of every notification.
pub const BODY: &str = "Open AtenIA to see what it asks and decide.";

/// How long taskd waits for the notification server.
const TIMEOUT: Duration = Duration::from_secs(5);

/// Tells the person that a decision is waiting.
pub trait Notify: Send + Sync + Debug + 'static {
    /// Shows the notification. Failures are the notifier's to log: a
    /// decision is raised whether or not the person was notified.
    fn decision_raised(&self) -> Boxed<'_, ()>;
}

/// `org.freedesktop.Notifications`, the part taskd uses.
#[proxy(
    interface = "org.freedesktop.Notifications",
    default_service = "org.freedesktop.Notifications",
    default_path = "/org/freedesktop/Notifications"
)]
pub trait Notifications {
    /// `Notify(s app_name, u replaces_id, s app_icon, s summary, s body,
    /// as actions, a{sv} hints, i expire_timeout) -> u id`.
    #[allow(clippy::too_many_arguments, reason = "the method of the specification")]
    fn notify(
        &self,
        app_name: &str,
        replaces_id: u32,
        app_icon: &str,
        summary: &str,
        body: &str,
        actions: &[&str],
        hints: HashMap<&str, zbus::Variant<'_>>,
        expire_timeout: i32,
    ) -> zbus::Result<u32>;
}

/// The production [`Notify`]: the notification server of the session bus.
#[derive(Debug, Clone)]
pub struct BusNotify {
    conn: Connection,
}

impl BusNotify {
    /// Notifies through `conn`, the session bus.
    #[must_use]
    pub const fn new(conn: Connection) -> Self {
        Self { conn }
    }

    async fn send(&self) -> zbus::Result<u32> {
        let proxy = NotificationsProxy::new(&self.conn).await?;
        // Urgency 1 is "normal"; it is the same for every decision, so the
        // notification says nothing about the decision.
        let hints = HashMap::from([("urgency", zbus::Variant::U8(1))]);
        proxy
            .notify(APP_NAME, 0, "", SUMMARY, BODY, &[], hints, -1)
            .await
    }
}

impl Notify for BusNotify {
    fn decision_raised(&self) -> Boxed<'_, ()> {
        Box::pin(async move {
            match tokio::time::timeout(TIMEOUT, self.send()).await {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => {
                    tracing::warn!(error = %e, "decision notification not shown");
                }
                Err(_) => tracing::warn!("decision notification timed out"),
            }
        })
    }
}
