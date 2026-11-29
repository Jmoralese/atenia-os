//! Property tests of the parsers that read untrusted bytes (threat model
//! C62: untrusted bytes are validated and fuzzed): MCP lines from a tool
//! server, `CONNECT` heads from a tool, and manifests; and of the two rules
//! those bytes must never get around: the bytes that run are capd's
//! canonical bytes (C17), and the proxy connects only to globally reachable
//! unicast addresses (C19).

#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use atenia_proto::capability::HostPattern;
use atenia_toolhost::egress::{AddressTable, parse_connect};
use atenia_toolhost::manifest::{self, Revision};
use atenia_toolhost::mcp::{call_line, classify, parse_json};
use proptest::prelude::*;
use serde_json::{Map, Value};

fn eras() -> [Revision; 2] {
    [Revision::Modern, Revision::parse("2025-11-25").unwrap()]
}

/// JSON values with the shapes MCP messages and tool arguments have.
fn a_json() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i32>().prop_map(|n| Value::from(i64::from(n))),
        (-1.0e9f64..1.0e9)
            .prop_map(|f| serde_json::Number::from_f64(f).map_or(Value::Null, Value::Number)),
        "[a-z\\u{e9}\\u{1f600}\"\\\\\\n\\t ]{0,8}".prop_map(Value::String),
    ];
    leaf.prop_recursive(3, 24, 4, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
            prop::collection::btree_map(
                prop_oneof![
                    Just("jsonrpc".to_owned()),
                    Just("id".to_owned()),
                    Just("method".to_owned()),
                    Just("result".to_owned()),
                    Just("error".to_owned()),
                    Just("params".to_owned()),
                    Just("tools".to_owned()),
                    Just("content".to_owned()),
                    "[a-z]{1,4}",
                ],
                inner,
                0..5
            )
            .prop_map(|m| Value::Object(m.into_iter().collect())),
        ]
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Any bytes a server writes on a line are either refused or classified;
    /// nothing panics.
    #[test]
    fn arbitrary_lines_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..256)) {
        if let Ok(v) = parse_json(&bytes) {
            for era in eras() {
                let _ = classify(&v, era);
            }
        }
    }

    /// Message-shaped JSON is classified or refused without panicking, in
    /// both eras.
    #[test]
    fn message_shaped_values_never_panic(v in a_json()) {
        let line = v.to_string();
        let parsed = parse_json(line.as_bytes()).unwrap();
        for era in eras() {
            let _ = classify(&parsed, era);
        }
    }

    /// The `tools/call` line carries capd's canonical text verbatim as
    /// `params.arguments`, as one line, whatever the arguments are.
    #[test]
    fn call_lines_carry_the_canonical_bytes(args in prop::collection::btree_map("[a-z\\u{e9}]{1,5}", a_json(), 0..5), id in any::<i64>()) {
        let text = Value::Object(args.into_iter().collect::<Map<_, _>>()).to_string();
        let canonical = atenia_capd::ijson::parse(&text).unwrap().canonical();
        for era in eras() {
            let line = call_line(id, "act", &canonical, &Map::new(), era);
            prop_assert!(line.ends_with("}}\n"));
            prop_assert_eq!(line.matches('\n').count(), 1);
            let body = &line[..line.len() - 3];
            let at = body.rfind("\"arguments\":").unwrap();
            prop_assert_eq!(&body[at + "\"arguments\":".len()..], canonical.as_str());
            let v = parse_json(line.trim_end().as_bytes()).unwrap();
            prop_assert_eq!(v["params"]["name"].as_str(), Some("act"));
            prop_assert!(v["params"]["arguments"].is_object());
        }
    }

    /// Any request head is refused or yields a target; nothing panics. A
    /// target the host syntax cannot hold matches no grant entry (#47).
    #[test]
    fn connect_heads_never_panic(head in "\\PC{0,64}", tail in "[\\r\\n a-zA-Z.:/@*]{0,16}") {
        let text = format!("CONNECT {head}{tail}");
        let _ = parse_connect(&head);
        if let Ok((host, _port)) = parse_connect(&text) {
            for pattern in ["*.example.org", "example.org", "127.0.0.1", "2001:db8::1"] {
                let p = HostPattern::parse(pattern).unwrap();
                if p.matches(&host) {
                    prop_assert!(HostPattern::parse(&host).is_ok(), "{host:?} matched {pattern}");
                }
            }
        }
    }

    /// CONNECT with a generated authority parses back to it, lower-cased.
    #[test]
    fn connect_heads_with_names_parse(host in "[a-zA-Z0-9-]{1,10}(\\.[a-z0-9-]{1,10}){0,3}", port in 1u16..) {
        let head = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n");
        prop_assert_eq!(parse_connect(&head), Ok((host.to_ascii_lowercase(), port)));
    }

    /// Private, loopback, shared, link-local and multicast IPv4 addresses
    /// are refused, also behind the NAT64 well-known prefix.
    #[test]
    fn local_ipv4_is_refused_also_through_nat64(low in any::<u32>(), block in 0usize..7) {
        let (base, len): (u32, u32) = [
            (0x0a00_0000, 8),   // 10/8
            (0x7f00_0000, 8),   // 127/8
            (0x6440_0000, 10),  // 100.64/10
            (0xa9fe_0000, 16),  // 169.254/16
            (0xac10_0000, 12),  // 172.16/12
            (0xc0a8_0000, 16),  // 192.168/16
            (0xe000_0000, 4),   // 224/4
        ][block];
        let addr = base | (low >> len);
        let table = AddressTable::shipped().unwrap();
        let v4 = Ipv4Addr::from(addr);
        prop_assert!(!table.allows(IpAddr::V4(v4)), "{v4}");
        let o = v4.octets();
        let nat64 = Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, u16::from_be_bytes([o[0], o[1]]), u16::from_be_bytes([o[2], o[3]]));
        prop_assert!(!table.allows(IpAddr::V6(nat64)), "{nat64}");
        prop_assert!(!table.allows(IpAddr::V6(v4.to_ipv6_mapped())), "mapped {v4}");
    }

    /// No IPv6 address outside 2000::/3 is accepted.
    #[test]
    fn ipv6_outside_global_unicast_is_refused(bits in any::<u128>()) {
        let table = AddressTable::shipped().unwrap();
        let addr = Ipv6Addr::from(bits);
        let nat64 = bits >> 32 == 0x0064_ff9b_0000_0000_0000_0000;
        if bits >> 125 != 0b001 && !nat64 {
            prop_assert!(!table.allows(IpAddr::V6(addr)), "{addr}");
        }
    }

    /// Any manifest text is accepted or refused without panicking.
    #[test]
    fn arbitrary_manifests_never_panic(text in "\\PC{0,200}") {
        let _ = manifest::parse(&text);
    }

    /// A manifest whose action has no effect, or declares read_only or
    /// reversible over a changing pointer, is refused whatever else it has.
    #[test]
    fn missing_or_downgraded_effects_are_always_refused(
        effect in prop::option::of(prop::sample::select(vec!["read_only", "reversible"])),
        access in prop::sample::select(vec!["write", "create", "delete"]),
        name in "[a-z][a-z_]{0,8}",
    ) {
        let effect_line = effect.map_or(String::new(), |e| format!("effect = \"{e}\"\n"));
        let text = format!(
            "schema = 1\nid = \"t\"\nname = \"T\"\nexec = \"/usr/lib/atenia/tools/t\"\nprotocol = [\"2026-07-28\"]\n\n[[action]]\nname = \"{name}\"\n{effect_line}paths = [{{ pointer = \"/p\", access = \"{access}\" }}]\n"
        );
        prop_assert!(manifest::parse(&text).is_err(), "{text}");
    }
}
