//! polkit for privileged scopes (ADR-0003 "Authorization", ADR-0005).
//!
//! capd asks polkit whether the caller of `Issue` is authorized for
//! `org.atenia.capabilities.grant-privileged`, with a `system-bus-name`
//! subject (the caller's unique name). capd is not root, so the action file
//! names `unix-user:atenia-capd` as its owner
//! (`org.freedesktop.policykit.owner`); without it polkit answers only root
//! for a subject of another user. `AllowUserInteraction` is passed only for
//! `Issue` with the option `interactive`. If polkit cannot be reached or
//! answers anything but "authorized", the request is refused: capd fails
//! closed.

use std::collections::HashMap;
use std::future::Future;

use atenia_proto::dbus::capabilities::POLKIT_GRANT_PRIVILEGED;
use zbus::Connection;
use zbus::Variant;

/// `CheckAuthorizationFlags.AllowUserInteraction`.
const ALLOW_USER_INTERACTION: u32 = 1;

/// Decides privileged scopes.
pub trait Authorize: Send + Sync + 'static {
    /// Whether `sender` may be granted a privileged scope. Any failure is
    /// `false`.
    fn authorize(&self, sender: &str, interactive: bool) -> impl Future<Output = bool> + Send;
}

/// The production [`Authorize`]: polkit on the system bus.
#[derive(Debug, Clone)]
pub struct Polkit {
    conn: Connection,
}

impl Polkit {
    /// polkit on `conn`.
    #[must_use]
    pub const fn new(conn: Connection) -> Self {
        Self { conn }
    }

    async fn check(&self, sender: &str, interactive: bool) -> zbus::Result<bool> {
        let mut details: HashMap<&str, Variant<'_>> = HashMap::new();
        details.insert("name", Variant::from(sender));
        let subject = ("system-bus-name", details);
        let flags = if interactive {
            ALLOW_USER_INTERACTION
        } else {
            0
        };
        let reply = self
            .conn
            .call_method(
                Some("org.freedesktop.PolicyKit1"),
                "/org/freedesktop/PolicyKit1/Authority",
                Some("org.freedesktop.PolicyKit1.Authority"),
                "CheckAuthorization",
                &(
                    subject,
                    POLKIT_GRANT_PRIVILEGED,
                    HashMap::<&str, &str>::new(),
                    flags,
                    "",
                ),
            )
            .await?;
        let (authorized, _challenge, _details): (bool, bool, HashMap<String, String>) =
            reply.body().deserialize()?;
        Ok(authorized)
    }
}

impl Authorize for Polkit {
    async fn authorize(&self, sender: &str, interactive: bool) -> bool {
        match self.check(sender, interactive).await {
            Ok(authorized) => authorized,
            Err(error) => {
                tracing::warn!(%error, "polkit could not be asked; refusing the privileged scope");
                false
            }
        }
    }
}
