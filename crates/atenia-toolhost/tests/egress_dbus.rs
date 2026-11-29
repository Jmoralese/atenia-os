//! `org.atenia.Egress1` over a real peer-to-peer D-Bus connection, as taskd
//! drives it (`docs/architecture/dbus/internal.md`): the signatures, the
//! errors, the in-flight rule on a tool's socket, the cut when the last call
//! closes, and the `ConnectionOpened` signal.

#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

use std::collections::HashMap;
use std::time::Duration;

use atenia_toolhost::egress::{AddressTable, Egress, Egress1Server, PATH, SystemResolver};
use futures_util::StreamExt;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UnixStream};
use zbus::connection::Builder;
use zbus::{Guid, OwnedVariant as OwnedValue};

const TASK: &str = "01jdq3v6m8x9k2c4t7w0yzab61";
const CHECK: &str = "01jdq3v6m8x9k2c4t7w0yzab70";

async fn pair(dir: &std::path::Path) -> (zbus::Connection, zbus::Connection) {
    let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
    a.set_nonblocking(true).unwrap();
    b.set_nonblocking(true).unwrap();
    let egress = Egress::new(
        dir.to_path_buf(),
        AddressTable::shipped().unwrap(),
        Box::new(SystemResolver),
    );
    let server = Builder::unix_stream(a)
        .server(Guid::generate())
        .p2p()
        .serve_at(PATH, Egress1Server(egress.clone()))
        .build();
    let client = Builder::unix_stream(b).p2p().build();
    let (server, client) = tokio::join!(server, client);
    let server = server.unwrap();
    egress.set_connection(server.clone());
    (server, client.unwrap())
}

async fn proxy(conn: &zbus::Connection) -> zbus::Proxy<'static> {
    zbus::proxy::Builder::new(conn)
        .destination("org.atenia.Egress1")
        .path(PATH)
        .interface("org.atenia.Egress1")
        .cache_properties(zbus::proxy::CacheProperties::No)
        .build()
        .await
        .unwrap()
}

/// Sends `CONNECT target` on the tool's socket; the first line of the
/// answer, or "" when the proxy closed without one. A proxy that refuses the
/// connection may close it before the request is written; that is the same
/// answer.
async fn connect(socket: &std::path::Path, target: &str) -> (String, Option<UnixStream>) {
    let mut s = UnixStream::connect(socket).await.unwrap();
    if s.write_all(format!("CONNECT {target} HTTP/1.1\r\n\r\n").as_bytes())
        .await
        .is_err()
    {
        return (String::new(), None);
    }
    let mut r = BufReader::new(s);
    let mut line = String::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), r.read_line(&mut line)).await;
    if line.contains(" 200 ") {
        let mut blank = String::new();
        r.read_line(&mut blank).await.unwrap();
        return (line.trim_end().to_owned(), Some(r.into_inner()));
    }
    (line.trim_end().to_owned(), None)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn taskd_drives_the_proxy_over_peer_to_peer_dbus() {
    let dir = tempfile::tempdir().unwrap();
    let (_server, client) = pair(dir.path()).await;
    let p = proxy(&client).await;
    let mut signals = zbus::MessageStream::from(&client).filter(|m| {
        let keep = m.as_ref().is_ok_and(|m| {
            m.header()
                .member()
                .is_some_and(|n| n.as_str() == "ConnectionOpened")
        });
        std::future::ready(keep)
    });

    // A literal address in the grant is accepted as named (ADR-0006), so a
    // loopback listener can stand for a granted host here.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hosts: Vec<(String, Vec<(String, u16)>)> =
        vec![("web".to_owned(), vec![("127.0.0.1".to_owned(), port)])];
    let info: HashMap<String, OwnedValue> = p.call("Configure", &(TASK, &hosts)).await.unwrap();
    let sockets: Vec<String> = info["sockets"].try_clone().unwrap().try_into().unwrap();
    let socket = dir.path().join("web.sock");
    assert_eq!(sockets, vec![socket.display().to_string()]);

    // Configure once; malformed task IDs and unknown tools are errors.
    let again: zbus::Result<HashMap<String, OwnedValue>> =
        p.call("Configure", &(TASK, &hosts)).await;
    assert!(again.unwrap_err().to_string().contains("IllegalTransition"));
    let unknown: zbus::Result<()> = p.call("Open", &("other", CHECK)).await;
    assert!(unknown.unwrap_err().to_string().contains("NotFound"));
    let bad: zbus::Result<()> = p.call("Open", &("web", "not-a-check")).await;
    assert!(bad.unwrap_err().to_string().contains("InvalidArgument"));

    // No call in flight: the connection is closed without an answer.
    assert_eq!(connect(&socket, &format!("127.0.0.1:{port}")).await.0, "");

    // A call in flight: the granted target connects, an ungranted one does not.
    let () = p.call("Open", &("web", CHECK)).await.unwrap();
    let (status, stream) = connect(&socket, &format!("127.0.0.1:{port}")).await;
    assert_eq!(status, "HTTP/1.1 200 Connection Established");
    let (mut upstream, _) = listener.accept().await.unwrap();
    let mut stream = stream.unwrap();
    stream.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    upstream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");
    let (status, _) = connect(&socket, &format!("127.0.0.2:{port}")).await;
    assert_eq!(status, "HTTP/1.1 403 Forbidden");
    let signal = tokio::time::timeout(Duration::from_secs(5), signals.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let (tool, check, host, sport, address): (String, String, String, u16, String) =
        signal.body().deserialize().unwrap();
    assert_eq!(
        (
            tool.as_str(),
            check.as_str(),
            host.as_str(),
            sport,
            address.as_str()
        ),
        ("web", CHECK, "127.0.0.1", port, "127.0.0.1")
    );

    // Closing the last call cuts the open connection and refuses new ones.
    let () = p.call("Close", &(CHECK,)).await.unwrap();
    let mut rest = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut rest)).await;
    assert!(read.is_ok(), "the connection was not cut");
    assert_eq!(connect(&socket, &format!("127.0.0.1:{port}")).await.0, "");
    let closed: zbus::Result<()> = p.call("Close", &(CHECK,)).await;
    assert!(closed.unwrap_err().to_string().contains("NotFound"));
}
