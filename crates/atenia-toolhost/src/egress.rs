//! The egress proxy, `atenia-egress` (ADR-0006, step 4; threat model C18,
//! C19), and its `org.atenia.Egress1` interface
//! (`docs/architecture/dbus/internal.md`).
//!
//! It is the only process of a task in the host network namespace. For each
//! tool with `network = "proxy"` it serves `/run/atenia-egress/<tool>.sock`,
//! which the toolhost binds into that tool's sandbox. On that socket it:
//!
//! * accepts a connection **only while taskd has a call to the tool open**
//!   (`Open` / `Close`), and cuts open connections when the last call ends;
//! * reads one request head, which must be `CONNECT host:port`, and checks
//!   `host:port` against the grant's host entries for that tool;
//! * resolves the name itself, once, and connects to an address it resolved
//!   that passes [`AddressTable::allows`], unless the grant names that
//!   address literally;
//! * answers `200`, then copies bytes both ways without reading them (TLS
//!   stays end to end), and emits `ConnectionOpened` for the trace.
//!
//! **Addresses.** The allow-list is generated at start from the IANA IPv4
//! and IPv6 Special-Purpose Address Registries as published on 2025-10-09,
//! shipped in `data/iana/` and compiled in. The standard library's address
//! predicates are never used.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use atenia_proto::capability::{HostPattern, ToolId};
use atenia_proto::catalog::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UnixListener, UnixStream};
use tokio::sync::watch;
use zbus::interface;
use zbus::{OwnedVariant as OwnedValue, Variant as Value};

/// The registries' publication date the table was generated from.
pub const REGISTRY_DATE: &str = "2025-10-09";

const IPV4_CSV: &str = include_str!("../data/iana/iana-ipv4-special-registry-2025-10-09.csv");
const IPV6_CSV: &str = include_str!("../data/iana/iana-ipv6-special-registry-2025-10-09.csv");

/// The largest CONNECT request head the proxy reads.
pub const MAX_HEAD_BYTES: usize = 8 * 1024;

/// How long a client has to send its request head, and the proxy to
/// resolve and connect.
pub const SETUP_TIMEOUT: Duration = Duration::from_secs(10);

/// The object path of `org.atenia.Egress1`.
pub const PATH: &str = "/org/atenia/Egress1";

/// One block of a registry, as 128-bit values (IPv4 in the low 32 bits).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Block {
    v6: bool,
    base: u128,
    len: u8,
    reachable: bool,
}

impl Block {
    fn contains(&self, v6: bool, addr: u128) -> bool {
        let bits: u8 = if self.v6 { 128 } else { 32 };
        if v6 != self.v6 {
            return false;
        }
        if self.len == 0 {
            return true;
        }
        let shift = u32::from(bits - self.len);
        (addr >> shift) == (self.base >> shift)
    }
}

/// The global-unicast allow-list.
#[derive(Debug, Clone)]
pub struct AddressTable {
    blocks: Vec<Block>,
}

/// Splits one CSV line into fields (quotes and doubled quotes as RFC 4180).
fn csv_fields(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, quoted) {
            ('"', true) if chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            ('"', _) => quoted = !quoted,
            (',', false) => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out
}

/// Parses `a.b.c.d/n` or `x::/n`, with an optional footnote (` [2]`).
fn parse_block(text: &str, reachable: bool) -> Result<Block, String> {
    let text = text.split(" [").next().unwrap_or(text).trim();
    let (addr, len) = text
        .split_once('/')
        .ok_or_else(|| format!("no prefix length in {text:?}"))?;
    let len: u8 = len
        .parse()
        .map_err(|_| format!("bad prefix length in {text:?}"))?;
    let (v6, base) = match addr
        .parse::<IpAddr>()
        .map_err(|_| format!("bad address in {text:?}"))?
    {
        IpAddr::V4(a) => (false, u128::from(u32::from(a))),
        IpAddr::V6(a) => (true, u128::from(a)),
    };
    if len > if v6 { 128 } else { 32 } {
        return Err(format!("prefix too long in {text:?}"));
    }
    Ok(Block {
        v6,
        base,
        len,
        reachable,
    })
}

fn parse_registry(csv: &str) -> Result<Vec<Block>, String> {
    let mut lines = csv.lines();
    let header = lines.next().ok_or("empty registry")?;
    let cols = csv_fields(header);
    let col = |name: &str| {
        cols.iter()
            .position(|c| c == name)
            .ok_or_else(|| format!("no column {name:?}"))
    };
    let (a, g) = (col("Address Block")?, col("Globally Reachable")?);
    let mut out = Vec::new();
    for line in lines.filter(|l| !l.trim().is_empty()) {
        let f = csv_fields(line);
        let blocks = f.get(a).ok_or("short row")?;
        // Only exactly "True" is reachable; "False", "N/A", footnotes and
        // blanks all refuse.
        let reachable = f.get(g).is_some_and(|v| v.trim() == "True");
        for b in blocks.split(',') {
            out.push(parse_block(b, reachable)?);
        }
    }
    Ok(out)
}

impl AddressTable {
    /// The table generated from the shipped registries.
    ///
    /// # Errors
    ///
    /// When a shipped file does not parse (a build defect; tests prove the
    /// shipped files do).
    pub fn shipped() -> Result<Self, String> {
        let mut blocks = parse_registry(IPV4_CSV)?;
        blocks.extend(parse_registry(IPV6_CSV)?);
        Ok(Self { blocks })
    }

    /// The address checked: a NAT64 well-known-prefix address
    /// (`64:ff9b::/96`) becomes the IPv4 address it embeds; nothing else is
    /// normalised.
    #[must_use]
    pub fn normalise(addr: IpAddr) -> IpAddr {
        if let IpAddr::V6(a) = addr {
            let s = a.segments();
            if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                let o = a.octets();
                return IpAddr::V4(Ipv4Addr::new(o[12], o[13], o[14], o[15]));
            }
        }
        addr
    }

    /// Whether `addr` is globally reachable unicast (ADR-0006).
    #[must_use]
    pub fn allows(&self, addr: IpAddr) -> bool {
        let (v6, value) = match Self::normalise(addr) {
            IpAddr::V4(a) => {
                let v = u32::from(a);
                // Outside 224.0.0.0/4 (multicast).
                if v >> 28 == 0xe {
                    return false;
                }
                (false, u128::from(v))
            }
            IpAddr::V6(a) => {
                let v = u128::from(a);
                // Inside 2000::/3 (global unicast).
                if v >> 125 != 0b001 {
                    return false;
                }
                (true, v)
            }
        };
        self.blocks
            .iter()
            .filter(|b| b.contains(v6, value))
            .max_by_key(|b| b.len)
            .is_none_or(|b| b.reachable)
    }
}

/// The host part of a CONNECT target in the form host patterns use: lower
/// case, an IPv6 address without brackets and in its canonical form.
fn target(authority: &str) -> Option<(String, u16)> {
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (h, p) = rest.split_once("]:")?;
        let a: Ipv6Addr = h.parse().ok()?;
        (a.to_string(), p)
    } else {
        let (h, p) = authority.rsplit_once(':')?;
        if h.contains(':') {
            return None;
        }
        (h.to_ascii_lowercase(), p)
    };
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((host, port.parse().ok()?))
}

/// Parses a request head: `CONNECT <authority> HTTP/1.x`, then header lines.
///
/// # Errors
///
/// The status line to answer with.
pub fn parse_connect(head: &str) -> Result<(String, u16), &'static str> {
    let line = head.split("\r\n").next().unwrap_or_default();
    let mut parts = line.split(' ');
    let (Some(method), Some(authority), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("400 Bad Request");
    };
    if method != "CONNECT" {
        return Err("405 Method Not Allowed");
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err("400 Bad Request");
    }
    target(authority).ok_or("400 Bad Request")
}

/// One tool's state.
#[derive(Debug)]
struct ToolState {
    hosts: Vec<(HostPattern, u16)>,
    open: Vec<String>,
    count: watch::Sender<usize>,
}

/// A tool's hosts, the first open check ID and a receiver of the open count.
type InFlight = (Vec<(HostPattern, u16)>, String, watch::Receiver<usize>);

/// The proxy's state, shared by the interface and the socket tasks.
pub struct Egress {
    dir: PathBuf,
    table: AddressTable,
    resolver: Box<dyn Resolve>,
    tools: Mutex<Option<BTreeMap<ToolId, ToolState>>>,
    conn: OnceLock<zbus::Connection>,
}

impl std::fmt::Debug for Egress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Egress")
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

/// Name resolution, replaceable in tests.
pub trait Resolve: Send + Sync {
    /// The addresses of `host`.
    fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = Vec<IpAddr>> + Send + '_>>;
}

/// The system resolver (`getaddrinfo(3)`: `/etc/hosts`, then DNS).
#[derive(Debug)]
pub struct SystemResolver;

impl Resolve for SystemResolver {
    fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = Vec<IpAddr>> + Send + '_>> {
        let host = host.to_owned();
        Box::pin(async move {
            tokio::net::lookup_host((host.as_str(), port))
                .await
                .map_or_else(
                    |_| Vec::new(),
                    |it| it.map(|a: SocketAddr| a.ip()).collect(),
                )
        })
    }
}

/// What happened to one connection, for the log, the signal and tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Connected to the address.
    Connected {
        /// The host.
        host: String,
        /// The port.
        port: u16,
        /// The address connected to.
        address: SocketAddr,
    },
    /// Refused with this status.
    Refused(&'static str),
}

impl Egress {
    /// A proxy that serves sockets in `dir`.
    #[must_use]
    pub fn new(dir: PathBuf, table: AddressTable, resolver: Box<dyn Resolve>) -> Arc<Self> {
        Arc::new(Self {
            dir,
            table,
            resolver,
            tools: Mutex::new(None),
            conn: OnceLock::new(),
        })
    }

    /// Sets the D-Bus connection signals are emitted on.
    pub fn set_connection(&self, conn: zbus::Connection) {
        let _ = self.conn.set(conn);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<BTreeMap<ToolId, ToolState>>> {
        self.tools
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// `Configure`: creates one socket per tool and starts serving it.
    ///
    /// # Errors
    ///
    /// `IllegalTransition` when already configured; `InvalidArgument` for a
    /// malformed tool or host; `Unavailable` when a socket cannot be made.
    pub fn configure(
        self: &Arc<Self>,
        task_id: &str,
        tools_hosts: Vec<(String, Vec<(String, u16)>)>,
    ) -> Result<Vec<String>, Error> {
        let _task: atenia_proto::id::TaskId = task_id
            .parse()
            .map_err(|e| Error::InvalidArgument(format!("task_id: {e}")))?;
        let mut map = BTreeMap::new();
        for (tool, hosts) in tools_hosts {
            let id =
                ToolId::parse(&tool).map_err(|e| Error::InvalidArgument(format!("tool: {e}")))?;
            let mut list = Vec::new();
            for (h, p) in hosts {
                let pat = HostPattern::parse(&h)
                    .map_err(|e| Error::InvalidArgument(format!("host: {e}")))?;
                if p == 0 {
                    return Err(Error::InvalidArgument("port 0".to_owned()));
                }
                list.push((pat, p));
            }
            if map
                .insert(
                    id,
                    ToolState {
                        hosts: list,
                        open: Vec::new(),
                        count: watch::channel(0).0,
                    },
                )
                .is_some()
            {
                return Err(Error::InvalidArgument(format!(
                    "tool {tool} is listed twice"
                )));
            }
        }
        let mut guard = self.lock();
        if guard.is_some() {
            return Err(Error::IllegalTransition(
                "the egress proxy is already configured".to_owned(),
            ));
        }
        std::fs::create_dir_all(&self.dir)
            .map_err(|e| Error::Unavailable(format!("{}: {e}", self.dir.display())))?;
        let mut sockets = Vec::new();
        for id in map.keys() {
            let path = self.dir.join(format!("{id}.sock"));
            let _ = std::fs::remove_file(&path);
            let listener = UnixListener::bind(&path)
                .map_err(|e| Error::Unavailable(format!("{}: {e}", path.display())))?;
            sockets.push(path.display().to_string());
            let me = Arc::clone(self);
            let tool = id.clone();
            tokio::spawn(async move { me.serve(tool, listener).await });
        }
        tracing::info!(tools = map.len(), "egress configured");
        *guard = Some(map);
        Ok(sockets)
    }

    /// `Open`.
    ///
    /// # Errors
    ///
    /// `IllegalTransition` before Configure, `NotFound` for an unknown tool,
    /// `InvalidArgument` for a malformed or repeated check ID.
    pub fn open(&self, tool: &str, check_id: &str) -> Result<(), Error> {
        let _: atenia_proto::id::CheckId = check_id
            .parse()
            .map_err(|e| Error::InvalidArgument(format!("check_id: {e}")))?;
        let mut guard = self.lock();
        let map = guard
            .as_mut()
            .ok_or_else(|| Error::IllegalTransition("not configured".to_owned()))?;
        if map.values().any(|t| t.open.iter().any(|c| c == check_id)) {
            return Err(Error::InvalidArgument(format!(
                "check {check_id} is already open"
            )));
        }
        let id = ToolId::parse(tool).map_err(|e| Error::InvalidArgument(format!("tool: {e}")))?;
        let t = map
            .get_mut(&id)
            .ok_or_else(|| Error::NotFound(format!("tool {tool} has no egress socket")))?;
        t.open.push(check_id.to_owned());
        t.count.send_replace(t.open.len());
        Ok(())
    }

    /// `Close`.
    ///
    /// # Errors
    ///
    /// `NotFound` when no call with that check ID is open.
    pub fn close(&self, check_id: &str) -> Result<(), Error> {
        let mut guard = self.lock();
        let map = guard
            .as_mut()
            .ok_or_else(|| Error::IllegalTransition("not configured".to_owned()))?;
        for t in map.values_mut() {
            if let Some(i) = t.open.iter().position(|c| c == check_id) {
                t.open.remove(i);
                t.count.send_replace(t.open.len());
                return Ok(());
            }
        }
        Err(Error::NotFound(format!("check {check_id} is not open")))
    }

    async fn serve(self: Arc<Self>, tool: ToolId, listener: UnixListener) {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                continue;
            };
            let me = Arc::clone(&self);
            let tool = tool.clone();
            tokio::spawn(async move { me.handle(&tool, stream).await });
        }
    }

    /// The tool's hosts, the first open check ID and a receiver of the open
    /// count, or `None` when no call is in flight.
    fn in_flight(&self, tool: &ToolId) -> Option<InFlight> {
        let guard = self.lock();
        let t = guard.as_ref()?.get(tool)?;
        let check = t.open.first()?.clone();
        Some((t.hosts.clone(), check, t.count.subscribe()))
    }

    /// Decides a CONNECT target: host match, then resolution and the
    /// address table, then the connection.
    pub async fn decide(
        &self,
        hosts: &[(HostPattern, u16)],
        host: &str,
        port: u16,
    ) -> (Verdict, Option<TcpStream>) {
        let Some((pattern, _)) = hosts.iter().find(|(p, pp)| *pp == port && p.matches(host)) else {
            return (Verdict::Refused("403 Forbidden"), None);
        };
        let literal = pattern.address();
        let candidates: Vec<IpAddr> = match host.parse::<IpAddr>() {
            Ok(a) => vec![a],
            Err(_) => self.resolver.resolve(host, port).await,
        };
        let Some(addr) = candidates
            .into_iter()
            .find(|a| literal == Some(*a) || self.table.allows(*a))
        else {
            return (Verdict::Refused("403 Forbidden"), None);
        };
        // A NAT64 address is connected to as resolved (the network's
        // translator handles it); only the check used its IPv4 form.
        let address = SocketAddr::new(addr, port);
        match tokio::time::timeout(SETUP_TIMEOUT, TcpStream::connect(address)).await {
            Ok(Ok(s)) => (
                Verdict::Connected {
                    host: host.to_owned(),
                    port,
                    address,
                },
                Some(s),
            ),
            _ => (Verdict::Refused("502 Bad Gateway"), None),
        }
    }

    async fn handle(&self, tool: &ToolId, mut client: UnixStream) -> Verdict {
        let Some((hosts, check, mut count)) = self.in_flight(tool) else {
            tracing::info!(tool = %tool, "connection refused: no call in flight");
            return Verdict::Refused("no call in flight");
        };
        let Ok(Some(head)) = tokio::time::timeout(SETUP_TIMEOUT, read_head(&mut client)).await
        else {
            let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
            return Verdict::Refused("400 Bad Request");
        };
        let (host, port) = match parse_connect(&head) {
            Ok(t) => t,
            Err(status) => {
                let _ = client
                    .write_all(format!("HTTP/1.1 {status}\r\n\r\n").as_bytes())
                    .await;
                return Verdict::Refused(status);
            }
        };
        let (verdict, upstream) = self.decide(&hosts, &host, port).await;
        let Some(mut upstream) = upstream else {
            let status = match &verdict {
                Verdict::Refused(s) => *s,
                Verdict::Connected { .. } => "502 Bad Gateway",
            };
            tracing::info!(tool = %tool, check = %check, %host, port, status, "connection refused");
            let _ = client
                .write_all(format!("HTTP/1.1 {status}\r\n\r\n").as_bytes())
                .await;
            return verdict;
        };
        if let Verdict::Connected { address, .. } = &verdict {
            tracing::info!(tool = %tool, check = %check, %host, port, %address, "connection opened");
            if let Some(conn) = self.conn.get() {
                let _ = conn
                    .emit_signal(
                        None::<()>,
                        PATH,
                        "org.atenia.Egress1",
                        "ConnectionOpened",
                        &(
                            tool.as_str(),
                            check.as_str(),
                            host.as_str(),
                            port,
                            address.ip().to_string(),
                        ),
                    )
                    .await;
            }
        }
        if client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .is_err()
        {
            return verdict;
        }
        tokio::select! {
            _ = tokio::io::copy_bidirectional(&mut client, &mut upstream) => {}
            _ = count.wait_for(|n| *n == 0) => {
                tracing::info!(tool = %tool, "connection cut: the last call ended");
            }
        }
        verdict
    }
}

async fn read_head(s: &mut UnixStream) -> Option<String> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    // Byte by byte, so nothing after the head (the client's TLS hello) is
    // consumed: it is relayed untouched.
    while buf.len() < MAX_HEAD_BYTES {
        if s.read(&mut byte).await.ok()? == 0 {
            return None;
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            return String::from_utf8(buf).ok();
        }
    }
    None
}

/// The zbus server of `org.atenia.Egress1`.
#[derive(Debug)]
pub struct Egress1Server(pub Arc<Egress>);

#[interface(name = "org.atenia.Egress1", introspection_docs = false)]
impl Egress1Server {
    #[zbus(out_args("info"))]
    fn configure(
        &self,
        task_id: &str,
        tools_hosts: Vec<(String, Vec<(String, u16)>)>,
    ) -> Result<HashMap<String, OwnedValue>, Error> {
        let sockets = self.0.configure(task_id, tools_hosts)?;
        let mut out = HashMap::new();
        out.insert(
            "sockets".to_owned(),
            OwnedValue::try_from(Value::from(sockets)).map_err(Error::ZBus)?,
        );
        Ok(out)
    }

    fn open(&self, tool: &str, check_id: &str) -> Result<(), Error> {
        self.0.open(tool, check_id)
    }

    fn close(&self, check_id: &str) -> Result<(), Error> {
        self.0.close(check_id)
    }

    #[zbus(signal)]
    async fn connection_opened(
        emitter: &zbus::object_server::SignalEmitter<'_>,
        tool: &str,
        check_id: &str,
        host: &str,
        port: u16,
        address: &str,
    ) -> zbus::Result<()>;
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::sync::Arc;

    use atenia_proto::capability::HostPattern;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use std::future::Future;
    use std::pin::Pin;

    use super::{AddressTable, Egress, Resolve, Verdict, parse_connect};

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn the_adr_refusals_and_acceptances_hold() {
        let t = AddressTable::shipped().unwrap();
        for bad in [
            "0.0.0.0",
            "127.0.0.1",
            "::ffff:127.0.0.1",
            "64:ff9b::7f00:1",
            "100.64.0.1",
            "10.0.0.1",
            "fec0::1",
            "2002:7f00:1::1",
            "2001::1",
            "::1",
            "::",
            "fc00::1",
            "fe80::1",
            "ff02::1",
            "224.0.0.1",
            "239.255.255.250",
            "255.255.255.255",
            "169.254.169.254",
            "172.16.0.1",
            "192.168.1.1",
            "192.0.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.9",
            "240.0.0.1",
            "64:ff9b:1::1",
            "2001:db8::1",
            "3fff::1",
            "::7f00:1",
            "64:ff9b::a00:1",
        ] {
            assert!(!t.allows(ip(bad)), "{bad} must be refused");
        }
        for good in [
            "93.184.215.14",
            "1.1.1.1",
            "198.51.101.10",
            "192.0.0.9",
            "2606:4700:4700::1111",
            "2001:1::1",
            "2001:4860:4860::8888",
            "64:ff9b::5db8:d70e",
            "2620:4f:8000::1",
        ] {
            assert!(t.allows(ip(good)), "{good} must be accepted");
        }
    }

    #[test]
    fn connect_heads_are_strict() {
        assert_eq!(
            parse_connect("CONNECT Example.ORG:443 HTTP/1.1\r\nHost: x\r\n\r\n"),
            Ok(("example.org".to_owned(), 443))
        );
        assert_eq!(
            parse_connect("CONNECT [2001:DB8::1]:8443 HTTP/1.1\r\n\r\n"),
            Ok(("2001:db8::1".to_owned(), 8443))
        );
        for bad in [
            "GET http://example.org/ HTTP/1.1\r\n\r\n",
            "CONNECT example.org HTTP/1.1\r\n\r\n",
            "CONNECT example.org:x HTTP/1.1\r\n\r\n",
            "CONNECT example.org:443 HTTP/2\r\n\r\n",
            "CONNECT  example.org:443 HTTP/1.1\r\n\r\n",
            "CONNECT ::1:443 HTTP/1.1\r\n\r\n",
            "CONNECT example.org:99999 HTTP/1.1\r\n\r\n",
        ] {
            assert!(parse_connect(bad).is_err(), "{bad:?}");
        }
    }

    struct Fixed(Vec<IpAddr>);
    impl Resolve for Fixed {
        fn resolve(
            &self,
            _: &str,
            _: u16,
        ) -> Pin<Box<dyn Future<Output = Vec<IpAddr>> + Send + '_>> {
            let v = self.0.clone();
            Box::pin(async move { v })
        }
    }

    #[tokio::test]
    async fn names_resolving_to_local_addresses_connect_to_nothing() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let d = tempfile::tempdir().unwrap();
        let egress = Egress::new(
            d.path().to_path_buf(),
            AddressTable::shipped().unwrap(),
            Box::new(Fixed(vec![
                ip("127.0.0.1"),
                ip("::ffff:127.0.0.1"),
                ip("0.0.0.0"),
            ])),
        );
        let hosts = vec![(HostPattern::parse("test.example").unwrap(), port)];
        let (v, s) = egress.decide(&hosts, "test.example", port).await;
        assert_eq!(v, Verdict::Refused("403 Forbidden"));
        assert!(s.is_none());
        // Another host or port than granted.
        assert!(
            egress
                .decide(&hosts, "other.example", port)
                .await
                .1
                .is_none()
        );
        assert!(
            egress
                .decide(&hosts, "test.example", port.wrapping_add(1))
                .await
                .1
                .is_none()
        );
        // The listener saw nothing.
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), listener.accept())
                .await
                .is_err()
        );
        // A literal grant of a loopback address is the person's explicit
        // choice (capd refuses loopback literals at Issue; this proves only
        // that the literal rule is applied to the literal pattern alone).
        let literal = vec![(HostPattern::parse("127.0.0.1").unwrap(), port)];
        assert!(egress.decide(&literal, "127.0.0.1", port).await.1.is_some());
    }

    #[tokio::test]
    async fn sockets_accept_only_while_a_call_is_open() {
        let d = tempfile::tempdir().unwrap();
        let egress = Egress::new(
            d.path().to_path_buf(),
            AddressTable::shipped().unwrap(),
            Box::new(Fixed(vec![])),
        );
        let sockets = egress
            .configure(
                "01hx0000000000000000000001",
                vec![("web".to_owned(), vec![("test.example".to_owned(), 443)])],
            )
            .unwrap();
        assert_eq!(sockets.len(), 1);
        let path = d.path().join("web.sock");
        // No call open: the connection is closed at once.
        let mut s = tokio::net::UnixStream::connect(&path).await.unwrap();
        s.write_all(b"CONNECT test.example:443 HTTP/1.1\r\n\r\n")
            .await
            .unwrap_or(());
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf).await;
        assert!(buf.is_empty(), "{}", String::from_utf8_lossy(&buf));
        // A call open: the request is read and refused (the name resolves to
        // nothing).
        egress.open("web", "01hx0000000000000000000000").unwrap();
        assert!(egress.open("web", "01hx0000000000000000000000").is_err());
        let mut s = tokio::net::UnixStream::connect(&path).await.unwrap();
        s.write_all(b"CONNECT test.example:443 HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf).await;
        assert!(String::from_utf8_lossy(&buf).starts_with("HTTP/1.1 403"));
        egress.close("01hx0000000000000000000000").unwrap();
        assert!(egress.close("01hx0000000000000000000000").is_err());
        let _ = Arc::clone(&egress);
    }
}
