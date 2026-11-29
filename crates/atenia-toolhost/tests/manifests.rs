//! The manifests shipped in `data/tools/` parse with the toolhost's schema
//! and with capd's rules, and say what the VM scenario relies on.

use atenia_toolhost::manifest::{Network, parse};

#[test]
fn the_test_manifests_parse_and_have_the_network_the_scenario_needs() {
    let probe = parse(include_str!("../../../data/tools/test/probe.toml")).unwrap();
    assert_eq!(probe.network, Network::None);
    assert!(probe.speaks_modern());
    let net = parse(include_str!("../../../data/tools/test/probe-net.toml")).unwrap();
    assert_eq!(net.network, Network::Proxy);
    assert_eq!(probe.exec, net.exec);
    for text in [
        include_str!("../../../data/tools/test/probe.toml"),
        include_str!("../../../data/tools/test/probe-net.toml"),
    ] {
        assert!(atenia_capd::manifest::parse_manifest(text).is_ok());
    }
}
