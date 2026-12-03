//! Host entries that are literal addresses (ADR-0015 section 3).
//!
//! `HostPattern` already accepts a literal only in its canonical form and
//! never after `*.`. One classification serves both places that need it:
//! capd applies it at `Issue`, and taskd's `grant` decision shows every
//! privileged literal with the fixed label [`PRIVILEGED_LABEL`]. Each
//! literal is:
//!
//! * **refused** (`PolicyDenied`, also with polkit): loopback, unspecified,
//!   link-local (which holds cloud metadata services), multicast and the
//!   limited broadcast address;
//! * **privileged** (polkit): every other address that is not globally
//!   reachable, such as private, shared (CGNAT), documentation and reserved
//!   ranges, and IPv6 unique-local addresses;
//! * **ordinary**: global unicast addresses.
//!
//! An IPv4-mapped (`::ffff:a.b.c.d`), IPv4-compatible (`::a.b.c.d`) or
//! well-known-prefix NAT64 (`64:ff9b::/96`) address is classified by the
//! IPv4 address in its low 32 bits, the only place those forms put it. An
//! address in the local-use NAT64 prefix `64:ff9b:1::/48` (RFC 8215) can
//! embed its IPv4 address at any RFC 6052 offset and may map to private
//! addresses, so it is never global: it is refused when the IPv4 address it
//! would embed under any layout that fits the prefix (/48, /56, /64, /96) is
//! refused, and privileged otherwise.
//!
//! The ranges are those of the IANA special-purpose address registries
//! (RFC 6890 and its updates). Where the registry marks a range as globally
//! reachable with exceptions, capd treats the whole range as not global, so
//! a doubtful address needs polkit rather than passing.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// How a `grant` decision names a [`AddressClass::Privileged`] literal, next
/// to the address (ADR-0015 section 3, threat model C20).
pub const PRIVILEGED_LABEL: &str = "a device on your local network or VPN";

/// How capd treats a literal address in a host entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressClass {
    /// Never grantable.
    Refused,
    /// Grantable with polkit, shown as "a device on your local network or
    /// VPN".
    Privileged,
    /// An ordinary host entry.
    Global,
}

/// The class of `addr`.
#[must_use]
pub fn classify(addr: IpAddr) -> AddressClass {
    match addr {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    }
}

fn in_v4(addr: Ipv4Addr, net: [u8; 4], prefix: u32) -> bool {
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    (u32::from(addr) & mask) == (u32::from(Ipv4Addr::from(net)) & mask)
}

fn classify_v4(a: Ipv4Addr) -> AddressClass {
    const REFUSED: &[([u8; 4], u32)] = &[
        ([0, 0, 0, 0], 8),          // "this network", including 0.0.0.0
        ([127, 0, 0, 0], 8),        // loopback
        ([169, 254, 0, 0], 16),     // link-local, cloud metadata
        ([224, 0, 0, 0], 4),        // multicast
        ([255, 255, 255, 255], 32), // limited broadcast
    ];
    const NOT_GLOBAL: &[([u8; 4], u32)] = &[
        ([10, 0, 0, 0], 8),
        ([100, 64, 0, 0], 10),
        ([172, 16, 0, 0], 12),
        ([192, 0, 0, 0], 24),
        ([192, 0, 2, 0], 24),
        ([192, 31, 196, 0], 24),
        ([192, 52, 193, 0], 24),
        ([192, 88, 99, 0], 24),
        ([192, 168, 0, 0], 16),
        ([192, 175, 48, 0], 24),
        ([198, 18, 0, 0], 15),
        ([198, 51, 100, 0], 24),
        ([203, 0, 113, 0], 24),
        ([240, 0, 0, 0], 4),
    ];
    if REFUSED.iter().any(|&(n, p)| in_v4(a, n, p)) {
        AddressClass::Refused
    } else if NOT_GLOBAL.iter().any(|&(n, p)| in_v4(a, n, p)) {
        AddressClass::Privileged
    } else {
        AddressClass::Global
    }
}

fn in_v6(addr: Ipv6Addr, net: Ipv6Addr, prefix: u32) -> bool {
    let mask = if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    };
    (u128::from(addr) & mask) == (u128::from(net) & mask)
}

/// The IPv4 address in the low 32 bits of an IPv4-mapped, IPv4-compatible
/// or well-known-prefix NAT64 (`64:ff9b::/96`) address. Each of these forms
/// has one layout only, so the address it embeds is known.
fn embedded_v4(a: Ipv6Addr) -> Option<Ipv4Addr> {
    let seg = a.segments();
    let mapped = seg[..5] == [0; 5] && seg[5] == 0xffff;
    let compatible = seg[..6] == [0; 6];
    let nat64 = in_v6(a, NAT64_WELL_KNOWN, 96);
    (mapped || compatible || nat64).then(|| v4_at(a.octets(), [12, 13, 14, 15]))
}

/// The well-known NAT64 prefix `64:ff9b::/96` (RFC 6052 section 2.1).
const NAT64_WELL_KNOWN: Ipv6Addr = Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0);

/// The local-use NAT64 prefix `64:ff9b:1::/48` (RFC 8215).
const NAT64_LOCAL_USE: Ipv6Addr = Ipv6Addr::new(0x64, 0xff9b, 1, 0, 0, 0, 0, 0);

/// Where the four octets of the IPv4 address sit, for each RFC 6052
/// section 2.2 layout whose prefix fits inside `64:ff9b:1::/48`: /48, /56,
/// /64 and /96. Octet 8 (bits 64 to 71, "u") is never part of the address.
/// The /32 and /40 layouts need a prefix shorter than the /48, which cannot
/// be allocated from it.
const LOCAL_USE_LAYOUTS: [[usize; 4]; 4] = [
    [6, 7, 9, 10],    // /48
    [7, 9, 10, 11],   // /56
    [9, 10, 11, 12],  // /64
    [12, 13, 14, 15], // /96
];

fn v4_at(octets: [u8; 16], at: [usize; 4]) -> Ipv4Addr {
    Ipv4Addr::new(octets[at[0]], octets[at[1]], octets[at[2]], octets[at[3]])
}

/// The class of an address in the local-use NAT64 prefix `64:ff9b:1::/48`.
///
/// RFC 8215 lets an operator carve a NAT64 prefix of any RFC 6052 length out
/// of it, and lets that prefix map to non-global IPv4 addresses (it lifts the
/// RFC 6052 section 3.1 restriction); IANA marks the range not globally
/// reachable. capd cannot know the layout a translator on the person's
/// network uses, and a translator ignores the bits after the IPv4 address,
/// so the low 32 bits alone prove nothing: `64:ff9b:1:c0a8:1:100:808:808`
/// is `8.8.8.8` under /96 and `192.168.1.1` under /48. So an address here is
/// never global: it is refused when the IPv4 address it embeds under any of
/// the layouts is refused, and privileged otherwise.
fn classify_local_use_nat64(a: Ipv6Addr) -> AddressClass {
    let octets = a.octets();
    if LOCAL_USE_LAYOUTS
        .iter()
        .any(|&at| classify_v4(v4_at(octets, at)) == AddressClass::Refused)
    {
        AddressClass::Refused
    } else {
        AddressClass::Privileged
    }
}

fn classify_v6(a: Ipv6Addr) -> AddressClass {
    if a.is_loopback() || a.is_unspecified() || a.is_multicast() {
        return AddressClass::Refused;
    }
    if in_v6(a, Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10) {
        return AddressClass::Refused;
    }
    if let Some(v4) = embedded_v4(a) {
        return classify_v4(v4);
    }
    if in_v6(a, NAT64_LOCAL_USE, 48) {
        return classify_local_use_nat64(a);
    }
    // Global unicast is 2000::/3, without the special ranges inside it.
    let not_global_in_2000: &[(Ipv6Addr, u32)] = &[
        (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23), // IETF protocol assignments
        (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32), // documentation
        (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16), // 6to4
        (Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20), // documentation
    ];
    let in_2000 = in_v6(a, Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0), 3);
    if in_2000 && !not_global_in_2000.iter().any(|&(n, p)| in_v6(a, n, p)) {
        AddressClass::Global
    } else {
        AddressClass::Privileged
    }
}

#[cfg(test)]
mod tests {
    use super::{AddressClass, classify};

    fn class(s: &str) -> AddressClass {
        classify(s.parse().unwrap())
    }

    /// The cases ADR-0015 section 3 names, and a few more of each class.
    #[test]
    fn literals_are_refused_privileged_or_global() {
        for refused in [
            "127.0.0.1",
            "127.255.0.9",
            "::1",
            "::ffff:127.0.0.1",
            "0.0.0.0",
            "::",
            "169.254.169.254",
            "fe80::1",
            "febf::1",
            "224.0.0.1",
            "239.1.2.3",
            "ff02::1",
            "255.255.255.255",
            "::127.0.0.1",
            "64:ff9b::7f00:1",
            "64:ff9b:1::a9fe:a9fe",
            "::ffff:169.254.169.254",
        ] {
            assert_eq!(class(refused), AddressClass::Refused, "{refused}");
        }
        for privileged in [
            "10.0.0.5",
            "100.64.1.2",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "192.0.2.1",
            "198.18.0.1",
            "240.0.0.1",
            "fc00::1",
            "fd12:3456::1",
            "2001:db8::1",
            "2002:c000:201::1",
            "::ffff:10.0.0.5",
            "64:ff9b::a00:5",
            "100::1",
        ] {
            assert_eq!(class(privileged), AddressClass::Privileged, "{privileged}");
        }
        for global in [
            "93.184.215.14",
            "8.8.8.8",
            "172.32.0.1",
            "2606:4700::1111",
            "2a00:1450:4001::1",
            "::ffff:93.184.215.14",
        ] {
            assert_eq!(class(global), AddressClass::Global, "{global}");
        }
    }

    /// RFC 8215's local-use prefix `64:ff9b:1::/48` is never global, and an
    /// address in it is refused when any RFC 6052 layout that fits the
    /// prefix would embed a refused IPv4 address.
    #[test]
    fn local_use_nat64_addresses_are_never_global() {
        for (addr, why) in [
            // 127.0.0.1 under /48, 8.8.8.8 under /96.
            ("64:ff9b:1:7f00:0:100:808:808", "127.0.0.1 under /48"),
            // Only the /56 reading is refused: 8.127.8.8 (/48), 8.8.8.8
            // (/64, /96).
            ("64:ff9b:1:87f:8:808:808:808", "127.8.8.8 under /56"),
            // Only the /64 reading is refused: 8.8.169.254 (/48),
            // 8.169.254.169 (/56), 254.8.8.8 (/96).
            (
                "64:ff9b:1:808:a9:fea9:fe08:808",
                "169.254.169.254 under /64",
            ),
            ("64:ff9b:1::a9fe:a9fe", "169.254.169.254 under /96"),
            // Only the /96 reading is refused: 8.8.8.8 (/48), 8.8.8.0 (/56),
            // 8.8.0.0 (/64).
            ("64:ff9b:1:808:8:800::", "0.0.0.0 under /96"),
            // A translator with the /48 layout ignores the low bits, which
            // read 8.8.8.8 only under /96.
            ("64:ff9b:1::808:808", "0.0.0.0 under /48"),
            ("64:ff9b:1::", "0.0.0.0 under every layout"),
            ("64:ff9b:1:e000:1:100:808:808", "224.0.1.1 under /48"),
        ] {
            assert_eq!(class(addr), AddressClass::Refused, "{addr} ({why})");
        }
        for addr in [
            // 192.168.1.1 under /48, 8.8.8.8 under /96: the grant needs
            // polkit and carries the local-network label.
            "64:ff9b:1:c0a8:1:100:808:808",
            // 8.8.8.8 under every layout: still not global (RFC 8215, IANA).
            "64:ff9b:1:808:8:808:808:808",
            // 10.0.0.5 under /96, 10.10.10.10 under /48, /56 and /64.
            "64:ff9b:1:a0a:a:a0a:a00:5",
        ] {
            assert_eq!(class(addr), AddressClass::Privileged, "{addr}");
        }
        // The well-known prefix keeps its single /96 layout (RFC 6052
        // section 3.1 forbids it for non-global IPv4).
        assert_eq!(class("64:ff9b::808:808"), AddressClass::Global);
        assert_eq!(class("64:ff9b::c0a8:101"), AddressClass::Privileged);
        assert_eq!(class("64:ff9b::7f00:1"), AddressClass::Refused);
    }
}
