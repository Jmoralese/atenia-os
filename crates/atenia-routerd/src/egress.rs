//! Where routerd may connect (ADR-0007 "Outbound connections", threat model
//! C50): only to the HTTPS base URLs of configured providers, and to nothing
//! at all under `local-only`.
//!
//! [`BaseUrl`] is the strict syntax of a provider's base URL. [`EgressGate`]
//! is the allow-list, rebuilt from the configuration at start and on every
//! change, and checked by [`crate::http::GuardedTransport`] before every
//! remote connection, whatever the adapter asked for.

use std::collections::BTreeSet;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::RwLock;

/// Why a base URL is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid base URL: {0}")]
pub struct UrlError(&'static str);

/// A provider's base URL: `https://host[:port][/path]`, nothing else.
///
/// The host is a DNS name of letters, digits and hyphens (lower-cased) whose
/// last label is not a number, a dotted-decimal IPv4 address or a bracketed
/// IPv6 address. There is no user information,
/// query or fragment, and the path has only unreserved characters and `/`,
/// with no empty, `.` or `..` segment. A trailing `/` is removed. Non-ASCII
/// names are refused rather than converted, so what the person configured is
/// exactly what routerd connects to.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BaseUrl {
    host: String,
    port: u16,
    path: String,
}

/// An HTTPS endpoint: host, port and absolute path.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Endpoint {
    /// Host as written in the base URL (IPv6 without brackets).
    pub host: String,
    /// TCP port.
    pub port: u16,
    /// Absolute path, starting with `/`.
    pub path: String,
}

impl Endpoint {
    /// The `Host` header value.
    #[must_use]
    pub fn authority(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == 443 {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

impl BaseUrl {
    /// Parses a base URL.
    ///
    /// # Errors
    ///
    /// [`UrlError`] for anything outside the syntax above.
    pub fn parse(text: &str) -> Result<Self, UrlError> {
        let rest = text
            .strip_prefix("https://")
            .ok_or(UrlError("only https:// URLs are allowed"))?;
        if rest.contains(['?', '#']) {
            return Err(UrlError("no query or fragment"));
        }
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        if authority.contains('@') {
            return Err(UrlError("no user information"));
        }
        let (host, port) = split_port(authority)?;
        let path = path.strip_suffix('/').unwrap_or(path);
        if !path.is_empty() {
            for segment in path[1..].split('/') {
                if segment.is_empty() || segment == "." || segment == ".." {
                    return Err(UrlError("empty, . or .. path segment"));
                }
                if !segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
                {
                    return Err(UrlError("path characters are A-Z a-z 0-9 - . _ ~ and /"));
                }
            }
        }
        Ok(Self {
            host,
            port,
            path: path.to_owned(),
        })
    }

    /// The endpoint at `suffix` (an absolute path) below this base URL.
    #[must_use]
    pub fn endpoint(&self, suffix: &str) -> Endpoint {
        Endpoint {
            host: self.host.clone(),
            port: self.port,
            path: format!("{}{suffix}", self.path),
        }
    }

    /// The `(host, port)` routerd may connect to for this URL.
    #[must_use]
    pub fn origin(&self) -> (String, u16) {
        (self.host.clone(), self.port)
    }
}

impl fmt::Display for BaseUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let e = self.endpoint("");
        write!(f, "https://{}{}", e.authority(), self.path)
    }
}

fn split_port(authority: &str) -> Result<(String, u16), UrlError> {
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let end = rest.find(']').ok_or(UrlError("unclosed IPv6 bracket"))?;
        let addr: Ipv6Addr = rest[..end]
            .parse()
            .map_err(|_| UrlError("invalid IPv6 address"))?;
        let after = &rest[end + 1..];
        let port = match after.strip_prefix(':') {
            Some(p) => Some(p),
            None if after.is_empty() => None,
            None => return Err(UrlError("text after the IPv6 address")),
        };
        (addr.to_string(), port)
    } else {
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        let host = host.to_ascii_lowercase();
        if host.parse::<Ipv4Addr>().is_err() && !is_dns_name(&host) {
            return Err(UrlError("the host is a DNS name or an IP address"));
        }
        (host, port)
    };
    let port = match port {
        None => 443,
        Some(p)
            if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && !p.starts_with('0') =>
        {
            p.parse().map_err(|_| UrlError("port out of range"))?
        }
        Some(_) => return Err(UrlError("invalid port")),
    };
    Ok((host, port))
}

/// Letters, digits and hyphens, labels of 1 to 63 that do not start or end
/// with a hyphen, at most 253 in all, and a last label that is not a number.
///
/// The last-label rule is the WHATWG URL Standard's "ends in a number"
/// check. `inet_aton` (behind `getaddrinfo`) reads a host whose parts are
/// all numbers, decimal, octal (leading `0`) or hexadecimal (`0x`), as an
/// IPv4 address, so `0x7f.0.0.1`, `0x7f000001` and `010.0.0.1` all reach
/// 127.0.0.1 or 8.0.0.1 although none is a dotted-decimal address. Every
/// such host ends in a number, so refusing those leaves only names the
/// resolver looks up in DNS.
fn is_dns_name(host: &str) -> bool {
    host.len() <= 253
        && host.rsplit('.').next().is_some_and(|last| !is_number(last))
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// Whether a lower-cased label is an IPv4 number part: decimal or octal
/// digits, or `0x` followed by hexadecimal digits (none is `0` to WHATWG).
fn is_number(label: &str) -> bool {
    match label.strip_prefix("0x") {
        Some(hex) => hex.bytes().all(|b| b.is_ascii_hexdigit()),
        None => !label.is_empty() && label.bytes().all(|b| b.is_ascii_digit()),
    }
}

/// Why the gate refused a connection.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EgressError {
    /// The privacy mode is `local-only`: no outbound connection at all.
    #[error("outbound connections are off under local-only")]
    LocalOnly,
    /// The host and port are not a configured provider's.
    #[error("{0} is not a configured provider")]
    NotAllowed(String),
}

#[derive(Debug, Default)]
struct GateState {
    remote_allowed: bool,
    origins: BTreeSet<(String, u16)>,
}

/// The allow-list of outbound connections.
#[derive(Debug, Default)]
pub struct EgressGate {
    state: RwLock<GateState>,
}

impl EgressGate {
    /// A gate that allows nothing until [`EgressGate::set`] is called.
    #[must_use]
    pub fn closed() -> Self {
        Self::default()
    }

    /// Replaces the allow-list: `remote_allowed` is false under
    /// `local-only`; `urls` are the configured providers' base URLs.
    pub fn set<'a>(&self, remote_allowed: bool, urls: impl IntoIterator<Item = &'a BaseUrl>) {
        let origins = urls.into_iter().map(BaseUrl::origin).collect();
        let mut state = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *state = GateState {
            remote_allowed,
            origins,
        };
    }

    /// Whether a connection to `endpoint` is allowed now.
    ///
    /// # Errors
    ///
    /// [`EgressError`] when it is not.
    pub fn check(&self, endpoint: &Endpoint) -> Result<(), EgressError> {
        let state = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !state.remote_allowed {
            return Err(EgressError::LocalOnly);
        }
        if state
            .origins
            .contains(&(endpoint.host.clone(), endpoint.port))
        {
            Ok(())
        } else {
            Err(EgressError::NotAllowed(endpoint.authority()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{BaseUrl, EgressError, EgressGate};

    #[test]
    fn base_urls_are_strict() {
        let u = BaseUrl::parse("https://API.Example.org/").unwrap();
        assert_eq!(u.to_string(), "https://api.example.org");
        assert_eq!(u.endpoint("/v1/messages").path, "/v1/messages");
        let u = BaseUrl::parse("https://gw.example.org:8443/api/v1").unwrap();
        assert_eq!(
            u.endpoint("/v1/chat/completions").path,
            "/api/v1/v1/chat/completions"
        );
        assert_eq!(u.endpoint("/x").authority(), "gw.example.org:8443");
        let u = BaseUrl::parse("https://[2001:db8::1]:444").unwrap();
        assert_eq!(u.to_string(), "https://[2001:db8::1]:444");
        assert!(BaseUrl::parse("https://192.0.2.1").is_ok());
        // Numbers elsewhere in a name are fine: only the last label decides
        // whether the resolver reads the host as an address.
        for good in [
            "https://0x7f.example.org",
            "https://api.0xabc.example",
            "https://1.2.3.example",
            "https://api.example.0xg",
            "https://api.example.0x1-net",
        ] {
            assert!(BaseUrl::parse(good).is_ok(), "{good}");
        }

        for bad in [
            "http://api.example.org",
            "https://",
            "https://user:pw@api.example.org",
            "https://api.example.org?x=1",
            "https://api.example.org#f",
            "https://api.example.org/a//b",
            "https://api.example.org/a/../b",
            "https://api.example.org/a%2fb",
            "https://api.example.org:0",
            "https://api.example.org:65536",
            "https://api.example.org:08",
            "https://api.example.org:",
            "https://-bad.example.org",
            "https://bücher.example",
            "https://api_example.org",
            "https://999.1.1.1",
            "https://api.example.123",
            "https://api.example.0x1f",
            "https://API.EXAMPLE.0X1F",
            "https://0x",
            "https://2130706433",
            "https://0177.0.0.1",
            "https://[::1",
            "https://[::1]x",
            "HTTPS://api.example.org",
        ] {
            assert!(BaseUrl::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_gate_allows_only_configured_origins_and_nothing_under_local_only() {
        let a = BaseUrl::parse("https://api.example.org").unwrap();
        let b = BaseUrl::parse("https://other.example.org").unwrap();
        let gate = EgressGate::closed();
        assert_eq!(gate.check(&a.endpoint("/v1")), Err(EgressError::LocalOnly));
        gate.set(true, [&a]);
        assert!(gate.check(&a.endpoint("/v1/messages")).is_ok());
        assert!(matches!(
            gate.check(&b.endpoint("/v1")),
            Err(EgressError::NotAllowed(_))
        ));
        let other_port = BaseUrl::parse("https://api.example.org:8443").unwrap();
        assert!(gate.check(&other_port.endpoint("/")).is_err());
        gate.set(false, [&a, &b]);
        assert_eq!(gate.check(&a.endpoint("/v1")), Err(EgressError::LocalOnly));
    }
}
