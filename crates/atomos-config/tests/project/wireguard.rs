// SPDX-License-Identifier: Apache-2.0

//! A tunnel on a project's network, and the machine that ends it.

use atomos_config::error::Error;

use super::{TUNNEL_END, TUNNELLED, assembled, origin, project_file, said_as_a_default};

#[test]
fn a_tunnel_on_a_project_s_network_ends_at_its_provider() {
    let source = TUNNELLED;
    let files = "networks:\n  - network: vpn\n    role: consumer\n    address: 10.99.0.5\n";
    let assembled = |source: &str| assembled(source, &[TUNNEL_END, files]);
    let machines = assembled(source).expect("the office assembles");
    // Its end is the network's provider, and nobody else's.
    let tunnel = &machines[0].wireguard;
    assert_eq!(tunnel.len(), 1);
    assert_eq!(tunnel[0].network.value, "vpn");
    assert_eq!(tunnel[0].port_or_default().get(), 51821);
    assert_eq!(tunnel[0].peers.value[0].name.value, "sensor-hall");
    assert!(machines[1].wireguard.is_empty());
    // Its server key is the provider's secret, which its vault holds.
    assert!(
        machines[0]
            .references()
            .iter()
            .any(|reference| reference.entry == "wireguard_vpn")
    );
    // A claim about a peer is of the project file's line.
    let claims = atomos_config::expectations::derive(&machines[0]);
    let peer = claims
        .iter()
        .find(|claim| claim.origin.field().contains("peers"))
        .expect("a claim about the peer");
    assert_eq!(peer.origin.file(), "atomos.project.yaml: ");
    assert!(
        peer.origin.field().starts_with("networks.vpn.peers"),
        "{}",
        peer.origin.field()
    );
    // Each claim of the tunnel, of the field the project file writes and
    // its line there: the port, each peer's key and address, the network the
    // tunnel is on by its name -- and what nobody writes, of the tunnel's
    // block.
    for (id, field, line) in [
        ("wireguard:listens/vpn", "networks.vpn.port", Some(12)),
        ("wireguard:keyed/vpn", "networks.name", Some(9)),
        (
            "wireguard:peer/vpn/sensor-hall",
            "networks.vpn.peers.key",
            Some(16),
        ),
        (
            "wireguard:routed/vpn/sensor-hall",
            "networks.vpn.peers.address",
            Some(15),
        ),
        (
            "wireguard:joined/vpn/sensor-hall",
            "networks.vpn.peers.key",
            Some(16),
        ),
    ] {
        assert_eq!(origin(&claims, id), project_file(field, line), "{id}");
    }
    assert_eq!(
        origin(&claims, "firewall:reverse_path/vpn"),
        said_as_a_default("networks.vpn")
    );
    // A port nobody writes is WireGuard's own, said of the field it is not
    // written in; a peer that sends everything, of its `tunnel`.
    let whole = source.replace("      port: 51821\n", "").replace(
        "          key: 1D/Om9uiKO+wSoe5Ki6wwVwcFSh25GCL7uiAVG+iKCM=\n",
        "          key: 1D/Om9uiKO+wSoe5Ki6wwVwcFSh25GCL7uiAVG+iKCM=\n          tunnel: full\n",
    );
    let routed = format!("{TUNNEL_END}firewall:\n  routes:\n    - from: vpn\n      to: uplink\n");
    let machines = crate::assembled(&whole, &[&routed, files]).expect("the office assembles");
    let claims = atomos_config::expectations::derive(&machines[0]);
    assert_eq!(
        origin(&claims, "wireguard:listens/vpn"),
        said_as_a_default("networks.vpn.port")
    );
    assert_eq!(
        origin(&claims, "wireguard:out/vpn/sensor-hall"),
        project_file("networks.vpn.peers.tunnel", Some(16))
    );

    // A peer outside the network is refused where it is written: the
    // project file.
    let outside = source.replace("address: 10.99.0.2", "address: 10.98.0.2");
    let Err(Error::Contradiction(refused)) = assembled(&outside) else {
        panic!("a peer outside its network");
    };
    // Said of the field as the project file writes it.
    assert_eq!(refused.path, "atomos.project.yaml", "{refused}");
    assert_eq!(
        refused.primary.field, "networks.vpn.peers.address",
        "{refused}"
    );
    assert_eq!(refused.primary.location.line, 15, "{refused}");
}

#[test]
fn a_tunnel_no_machine_ends_is_refused() {
    // Both machines on `vpn`, neither its provider: its tunnel has no end.
    let unended = TUNNEL_END.replace(
        "network: vpn\n    role: provider",
        "network: vpn\n    role: consumer\n    address: 10.99.0.1",
    );
    let files = "networks:\n  - network: vpn\n    role: consumer\n    address: 10.99.0.5\n";
    // `vpn` then somebody else's, which the project says the internet is
    // not on.
    let unprovided = TUNNELLED.replacen(
        "          key: 1D/Om9uiKO+wSoe5Ki6wwVwcFSh25GCL7uiAVG+iKCM=\nmachines:",
        "          key: 1D/Om9uiKO+wSoe5Ki6wwVwcFSh25GCL7uiAVG+iKCM=\n    internet: none\nmachines:",
        1,
    );
    let Err(Error::Contradiction(refused)) = assembled(&unprovided, &[&unended, files]) else {
        panic!("a tunnel no machine ends");
    };
    assert_eq!(refused.path, "atomos.project.yaml", "{refused}");
    assert_eq!(
        refused.problem,
        "\"vpn\" has a tunnel that no machine ends: no machine of the project provides it"
    );
    // Said at the tunnel's first line, below `wireguard:`, and of the
    // network it is on.
    assert_eq!(
        (
            refused.primary.field.as_str(),
            refused.primary.location.line
        ),
        ("networks.vpn", 12),
        "{refused}"
    );
    assert_eq!(
        (
            refused.related[0].field.as_str(),
            refused.related[0].location.line
        ),
        ("networks.name", 9),
        "{refused}"
    );
    assert!(
        refused
            .remedy
            .starts_with("the network's end is the machine that provides it"),
        "{refused}"
    );
    // A peer nothing would check is refused with it, rather than read.
    let outside = unprovided.replace("address: 10.99.0.2", "address: 10.98.0.2");
    let Err(Error::Contradiction(refused)) = assembled(&outside, &[&unended, files]) else {
        panic!("a tunnel no machine ends, with a peer outside its network");
    };
    assert_eq!(refused.primary.field, "networks.vpn", "{refused}");
}

#[test]
fn a_tunnel_its_network_s_provider_ends_is_accepted() {
    // The near miss: the same project with `gw` the provider of `vpn`.
    let files = "networks:\n  - network: vpn\n    role: consumer\n    address: 10.99.0.5\n";
    let machines = assembled(TUNNELLED, &[TUNNEL_END, files]).expect("the office assembles");
    assert_eq!(machines[0].wireguard.len(), 1);
    // And its peers are still held to the network, at their own lines.
    let outside = TUNNELLED.replace("address: 10.99.0.2", "address: 10.98.0.2");
    let Err(Error::Contradiction(refused)) = assembled(&outside, &[TUNNEL_END, files]) else {
        panic!("a peer outside its network");
    };
    assert_eq!(
        (
            refused.primary.field.as_str(),
            refused.primary.location.line
        ),
        ("networks.vpn.peers.address", 15),
        "{refused}"
    );
}
