//! Clients of the session services, from `atenia-proto`, without property
//! caching: every property read asks the service, so what is printed is
//! what the service holds now.

use atenia_proto::dbus::decisions::{Decision1Proxy, Decisions1Proxy, decision_path};
use atenia_proto::dbus::router::Router1Proxy;
use atenia_proto::dbus::tasks::{Task1Proxy, Tasks1Proxy};
use atenia_proto::id::{DecisionId, TaskId};
use zbus::proxy::CacheProperties;
use zbus::{Connection, OwnedObjectPath};

use crate::error::{CtlError, Service};

fn built<T>(service: Service, result: zbus::Result<T>) -> Result<T, CtlError> {
    result.map_err(|e| CtlError::from_zbus(service, "cannot reach the service", &e))
}

/// `org.atenia.Tasks1`.
pub async fn tasks(conn: &Connection) -> Result<Tasks1Proxy<'static>, CtlError> {
    built(
        Service::Taskd,
        Tasks1Proxy::builder(conn)
            .cache_properties(CacheProperties::No)
            .build()
            .await,
    )
}

/// The `org.atenia.Task1` object at `path`.
pub async fn task_at(
    conn: &Connection,
    path: OwnedObjectPath,
) -> Result<Task1Proxy<'static>, CtlError> {
    built(
        Service::Taskd,
        Task1Proxy::builder(conn)
            .cache_properties(CacheProperties::No)
            .path(path)
            .build()
            .await,
    )
}

/// The `org.atenia.Task1` object of `id`, after `Tasks1.Get` confirmed
/// that the task exists.
pub async fn task(conn: &Connection, id: &TaskId) -> Result<Task1Proxy<'static>, CtlError> {
    let path = tasks(conn)
        .await?
        .get(id.as_str())
        .await
        .map_err(|e| CtlError::from_service(Service::Taskd, &format!("task {id}"), e))?;
    task_at(conn, path).await
}

/// `org.atenia.Decisions1`.
pub async fn decisions(conn: &Connection) -> Result<Decisions1Proxy<'static>, CtlError> {
    built(
        Service::Taskd,
        Decisions1Proxy::builder(conn)
            .cache_properties(CacheProperties::No)
            .build()
            .await,
    )
}

/// The `org.atenia.Decision1` object of `id`.
pub async fn decision(
    conn: &Connection,
    id: &DecisionId,
) -> Result<Decision1Proxy<'static>, CtlError> {
    let path =
        decision_path(id).map_err(|e| CtlError::from_service(Service::Taskd, "decision", e))?;
    built(
        Service::Taskd,
        Decision1Proxy::builder(conn)
            .cache_properties(CacheProperties::No)
            .path(path)
            .build()
            .await,
    )
}

/// `org.atenia.Router1`.
pub async fn router(conn: &Connection) -> Result<Router1Proxy<'static>, CtlError> {
    built(
        Service::Routerd,
        Router1Proxy::builder(conn)
            .cache_properties(CacheProperties::No)
            .build()
            .await,
    )
}

/// The last element of an object path (`.../task/<id>` gives `<id>`).
#[must_use]
pub fn last_segment(path: &OwnedObjectPath) -> String {
    path.as_str()
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_owned()
}
