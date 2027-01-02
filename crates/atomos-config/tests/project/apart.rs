// SPDX-License-Identifier: Apache-2.0

//! A network's clients kept apart (Q-492): one reaches another only through
//! the network's provider, on what a machine of the project there opens to
//! the network -- derived from every machine's openings across the project,
//! never written; a machine that opens something there with no address to
//! be reached at refused; and `isolation: none` the weakening it is.
//!
//! Each test names its technique; the oracle is the decision's sentence
//! ("wanted peer access ... is allowed explicitly like any service access")
//! and the research's section 2.1 (the opening's `reachable_from` is the one
//! expression of reachability), never what the code printed before.

use atomos_config::expectations::{self, Check};
use atomos_config::openings::{Hairpin, hairpins};
use atomos_config::schema::Config;
use atomos_config::schema::firewall::Protocol;
use atomos_test_world::answer::Outcome;

use super::{OFFICE, ROUTER, office_of, refused};
use crate::common::places::written;
use crate::common::projects::named;

/// A file server on `lan` at a fixed address, answering SMB to the network
/// and a second service to another network alone.
const NAS: &str = "\
networks:
  - network: lan
    role: consumer
    address: 192.168.10.5
services:
  - name: files
    package: samba
    command: [/usr/sbin/smbd, --foreground]
    speaks: [smb]
    reachable_from: [lan]
";

/// The office's machines, the file server `files` written as `nas`.
fn office_with(files: &str) -> Vec<Config> {
    office_of(OFFICE, &[("gw", ROUTER), ("files", files)])
        .unwrap_or_else(|error| panic!("the office assembles: {}", atomos_error::said(&error)))
}

#[test]
fn the_provider_lets_a_client_through_to_what_a_machine_opens_and_to_nothing_else() {
    // Equivalence partitions of an opening of `files`: reachable from `lan`
    // (let through, at its address and port) -- and of the machines on
    // `lan`: the provider itself (nothing: its own openings are its input
    // chain's), a single machine with an address (its openings), a class
    // (none: it opens nothing here).
    let machines = office_with(NAS);
    let gw = named(&machines, "gw");
    assert_eq!(
        hairpins(gw),
        [Hairpin {
            network: "lan".to_owned(),
            machine: "files".to_owned(),
            address: "192.168.10.5".to_owned(),
            protocol: Protocol::Tcp,
            port: 445,
            source: None,
            because: "service files (smb), which this file asked for".to_owned(),
        }]
    );
    // Only the provider lets anybody through: the server itself lets
    // nobody through to anybody.
    assert_eq!(hairpins(named(&machines, "files")), Vec::<Hairpin>::new());
    // Claimed of the loaded ruleset, said of the server's entry in the
    // project file, the one line its address and openings are derived from.
    let claims = expectations::derive(gw);
    let claim = claims
        .iter()
        .find(|claim| claim.id == "firewall:hairpin/lan/files/tcp/445")
        .unwrap_or_else(|| panic!("claimed: {claims:#?}"));
    assert!(claim.origin.in_project(), "{claim:?}");
    assert_eq!(claim.origin.field(), "machines.name");
    // At the server's own name, never the list's or another entry's.
    assert_eq!(
        claim.origin.place(),
        Some(written(OFFICE, "name:", "files"))
    );
    assert_eq!(
        claim.check,
        Check::CommandOutputContains {
            argv: ["nft", "-t", "list", "ruleset"].map(str::to_owned).to_vec(),
            needle: "oifname \"lan\" ip daddr 192.168.10.5 tcp dport 445 accept".to_owned(),
        }
    );
}

#[test]
fn a_machine_kept_apart_is_claimed_reached_on_what_it_opens_by_a_client_that_takes_late_answers() {
    // The coordinator's decision of 2026-12-22: on a network its provider
    // keeps apart, a machine with an address of its own is reached on each
    // TCP port it opens there, what a client sends acknowledged -- asked by
    // the prober as a Windows or macOS client asks, with the provider
    // beside. Partitions: the machine kept apart (claimed, told so by the
    // assembly), the provider itself (nothing: it is not kept apart), the
    // network saying `none` (nothing).
    let machines = office_with(NAS);
    let files = named(&machines, "files");
    assert!(
        files
            .networks
            .iter()
            .any(|network| network.name.value == "lan" && network.kept_apart_by_its_provider)
    );
    let claims = expectations::derive(files);
    let claim = claims
        .iter()
        .find(|claim| claim.id == "networks:reached_apart/lan/tcp/445")
        .unwrap_or_else(|| panic!("claimed: {claims:#?}"));
    assert_eq!(
        claim.check,
        Check::ReachedApart {
            network: "lan".to_owned(),
            port: atomos_config::schema::firewall::Port::tcp(445),
        }
    );
    assert_eq!(claim.origin.field(), "networks.network");
    let expectations::Breaker::Commands {
        breaks, outcome, ..
    } = &claim.breaker
    else {
        panic!("broken by commands: {claim:?}");
    };
    // Its probe's handshake dropped as it arrives: no answer.
    assert_eq!(*outcome, Outcome::Silent);
    assert!(
        breaks.contains("nft insert rule inet atomos input iifname \'\"lan\"\' tcp dport 445 drop"),
        "{breaks}"
    );
    let gw = named(&machines, "gw");
    assert!(
        !gw.networks
            .iter()
            .any(|network| network.kept_apart_by_its_provider)
    );
    assert!(
        !expectations::derive(gw)
            .iter()
            .any(|claim| claim.id.starts_with("networks:reached_apart/"))
    );
    let together = OFFICE.replace("    vlan: 10\n", "    vlan: 10\n    isolation: none\n");
    let machines = office_of(&together, &[("gw", ROUTER), ("files", NAS)]).expect("assembles");
    assert!(
        !expectations::derive(named(&machines, "files"))
            .iter()
            .any(|claim| claim.id.starts_with("networks:reached_apart/"))
    );
}

#[test]
fn a_network_that_says_none_lets_nothing_through_one_by_one() {
    // The other partition of `isolation`: with every client reaching every
    // other, there is nothing to let through one by one, and nothing is
    // derived.
    let together = OFFICE.replace("    vlan: 10\n", "    vlan: 10\n    isolation: none\n");
    let machines = office_of(&together, &[("gw", ROUTER), ("files", NAS)]).expect("assembles");
    assert_eq!(hairpins(named(&machines, "gw")), Vec::<Hairpin>::new());
    assert!(
        !expectations::derive(named(&machines, "gw"))
            .iter()
            .any(|claim| claim.id.starts_with("firewall:hairpin/")),
    );
}

/// An office whose `keeper` holds the backups of each machine of
/// `sources`, named with its address on `lan`, the router running `lan`.
fn backed_up(sources: &[(&str, &str)]) -> Vec<Config> {
    let machines = sources
        .iter()
        .map(|(name, _)| format!("  - name: {name}\n    instances: one"))
        .collect::<Vec<_>>()
        .join("\n");
    let project = format!(
        "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    timezone: \
         Europe/Berlin\nnetworks:\n  - name: uplink\n    internet: exposed\n  - name: lan\n    \
         range: 192.168.10.0/24\n    vlan: 10\nmachines:\n  - name: gw\n    instances: one\n  \
         - name: keeper\n    instances: one\n{machines}\n"
    );
    let pooled = |address: &str, holds: &str| {
        format!(
            "networks:\n  - network: lan\n    address: {address}\nvault:\n  unlock: \
             passphrase\npools:\n  - name: data\n    disks: 1\n    \
             encrypted: true\n    datasets:\n      - name: srv\n        path: /srv\n{holds}"
        )
    };
    let keeper = pooled("192.168.10.2", "    holds: [backups]\n");
    let files: Vec<(String, String)> = sources
        .iter()
        .map(|(name, address)| ((*name).to_owned(), pooled(address, "")))
        .collect();
    let mut written = vec![("gw", ROUTER), ("keeper", keeper.as_str())];
    written.extend(
        files
            .iter()
            .map(|(name, file)| (name.as_str(), file.as_str())),
    );
    office_of(&project, &written)
        .unwrap_or_else(|error| panic!("assembles: {}", atomos_error::said(&error)))
}

#[test]
fn an_opening_narrowed_to_one_sender_is_let_through_from_that_sender_alone() {
    // Q-454: the backup's endpoint of `files` answers its hub alone; through
    // the provider of their network, only the hub reaches it -- the opening's
    // narrowing carried over, a boundary of one address.
    let machines = backed_up(&[("files", "192.168.10.20")]);
    // And the hub's own endpoint, which the machine it pulls fetches its
    // backups back from, answers that machine alone.
    let port = atomos_config::schema::backup::PORT;
    let narrowed: Vec<(String, Option<String>, String)> = hairpins(named(&machines, "gw"))
        .into_iter()
        .filter(|hairpin| hairpin.port == port)
        .map(|hairpin| {
            (
                hairpin.machine.clone(),
                hairpin.source.clone(),
                hairpin.matched(),
            )
        })
        .collect();
    assert_eq!(
        narrowed,
        [
            (
                "files".to_owned(),
                Some("192.168.10.2".to_owned()),
                format!("ip saddr 192.168.10.2 ip daddr 192.168.10.20 tcp dport {port}")
            ),
            (
                "keeper".to_owned(),
                Some("192.168.10.20".to_owned()),
                format!("ip saddr 192.168.10.20 ip daddr 192.168.10.2 tcp dport {port}")
            ),
        ]
    );
}

#[test]
fn a_hub_pulling_several_machines_is_claimed_once_for_each_sender() {
    // Each source of a hub is let through to the hub's endpoint alone, so
    // one machine, protocol and port carry as many allowances as senders:
    // each claimed under an identifier of its own (claim identifiers are
    // unique, `expectations`), its sender in it.
    let machines = backed_up(&[("files", "192.168.10.20"), ("desk", "192.168.10.21")]);
    let port = atomos_config::schema::backup::PORT;
    let mut ids: Vec<String> = expectations::derive(named(&machines, "gw"))
        .into_iter()
        .map(|claim| claim.id)
        .filter(|id| id.starts_with("firewall:hairpin/lan/keeper/"))
        .collect();
    ids.sort();
    assert_eq!(
        ids,
        [
            format!("firewall:hairpin/lan/keeper/tcp/{port}/from/192.168.10.20"),
            format!("firewall:hairpin/lan/keeper/tcp/{port}/from/192.168.10.21"),
        ]
    );
}

#[test]
fn an_opening_narrowed_to_one_sender_is_claimed_reached_by_nobody_else() {
    // Boundary of the claim: a backup's endpoint answers its hub alone, and
    // the prober, which is not the hub, is never claimed to reach it.
    let machines = backed_up(&[("files", "192.168.10.20")]);
    let claimed: Vec<String> = expectations::derive(named(&machines, "files"))
        .into_iter()
        .map(|claim| claim.id)
        .filter(|id| id.starts_with("networks:reached_apart/"))
        .collect();
    assert_eq!(claimed, Vec::<String>::new());
}

#[test]
fn a_member_of_the_provider_s_pair_is_let_through_to_nobody() {
    // Decision 0128: the partner answers the network's clients as the
    // member does, on the wire; its openings there -- the resolver, the
    // clock, DHCP failover -- are never let through from one client to
    // another. The server beside them is.
    let paired = "\
name: office
domain: office.example.com
sites:
  - name: berlin
    timezone: Europe/Berlin
networks:
  - name: uplink
    internet: exposed
  - name: lan
    range: 192.168.10.0/24
    vlan: 10
    dhcp: 192.168.10.100-192.168.10.200
machines:
  - name: gw
    instances: pair
  - name: files
    instances: one
";
    let pair = "networks:\n  - network: lan\n    role: provider\n  - network: uplink\n    role: \
                consumer\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: \
                passphrase\n";
    let machines = office_of(paired, &[("gw-a", pair), ("gw-b", pair), ("files", NAS)])
        .unwrap_or_else(|error| panic!("assembles: {}", atomos_error::said(&error)));
    for member in ["gw-a", "gw-b"] {
        let reached: Vec<String> = hairpins(named(&machines, member))
            .into_iter()
            .map(|hairpin| hairpin.machine)
            .collect();
        assert_eq!(reached, ["files"], "{member}");
    }
}

#[test]
fn a_machine_opening_to_a_network_kept_apart_with_no_address_there_is_refused() {
    // The provider names a machine by its address; a class's devices and a
    // machine on DHCP have none it knows at build time, so their opening
    // would answer nobody: refused at the machine's line for the network
    // (partitions: a single machine on DHCP, a class) -- and accepted where
    // the network says `none`, every client reaching every other.
    let on_dhcp = NAS.replace("address: 192.168.10.5", "address: dhcp");
    let said = refused(office_of(OFFICE, &[("gw", ROUTER), ("files", &on_dhcp)]));
    assert_eq!(
        (said.path.as_str(), said.field.as_str()),
        ("files.atomos.yaml", "networks.network"),
        "{said}"
    );
    assert!(said.problem.contains("opens tcp/445 to \"lan\""), "{said}");
    assert!(said.found.contains("address: dhcp"), "{said}");
    assert!(said.remedy.contains("Q-492"), "{said}");

    let class = NAS.replace("    address: 192.168.10.5\n", "");
    let said = refused(office_of(OFFICE, &[("gw", ROUTER), ("kiosk", &class)]));
    assert_eq!(said.path, "kiosk.atomos.yaml", "{said}");
    assert!(said.problem.starts_with("a class's device opens"), "{said}");
    assert!(said.found.contains("a class"), "{said}");

    let together = OFFICE.replace("    vlan: 10\n", "    vlan: 10\n    isolation: none\n");
    office_of(&together, &[("gw", ROUTER), ("files", &on_dhcp)])
        .unwrap_or_else(|error| panic!("accepted: {}", atomos_error::said(&error)));
}

#[test]
fn a_network_s_ceilings_hold_what_its_clients_start_to_a_machine_of_the_project() {
    // Roadmap M5.64 with Q-492: ceilings on a network kept apart, no route
    // leaving it, hold what its clients start through the provider to the
    // file server -- and are refused where nothing of the project there
    // opens anything (state: before and after the server's opening).
    let ceilings = OFFICE.replace(
        "    vlan: 10\n",
        "    vlan: 10\n    connections:\n      concurrent: 64\n",
    );
    let held = office_of(&ceilings, &[("gw", ROUTER), ("files", NAS)])
        .unwrap_or_else(|error| panic!("accepted: {}", atomos_error::said(&error)));
    assert!(named(&held, "gw").networks[0].connections.is_some());
    let silent = NAS.replace(
        "services:\n  - name: files\n    package: samba\n    command: [/usr/sbin/smbd, \
         --foreground]\n    speaks: [smb]\n    reachable_from: [lan]\n",
        "",
    );
    let Err(atomos_config::error::Error::Contradiction(refused)) =
        office_of(&ceilings, &[("gw", ROUTER), ("files", &silent)])
    else {
        panic!("ceilings that hold nothing accepted");
    };
    assert_eq!(refused.primary.field, "networks.connections");
}

#[test]
fn clients_reaching_each_other_are_said_with_what_their_network_carries() {
    // Q-338, Q-492: one finding for the network, worded by what it carries
    // -- the devices it hands addresses to and the project's machines on it.
    let together = OFFICE.replace("    vlan: 10\n", "    vlan: 10\n    isolation: none\n");
    let machines = office_of(&together, &[("gw", ROUTER), ("files", NAS)]).expect("assembles");
    let raised: Vec<_> = atomos_config::caveats::derive(named(&machines, "gw"))
        .into_iter()
        .filter(|warning| warning.id() == "clients-not-isolated")
        .collect();
    assert_eq!(raised.len(), 1, "{raised:?}");
    for told in [
        "every device it hands an address to, foreign ones among them",
        "the project's files",
    ] {
        assert!(raised[0].text.contains(told), "{told}: {}", raised[0].text);
    }
    // Raised where the network is provided, never by a machine that joins it.
    assert!(
        atomos_config::caveats::derive(named(&machines, "files"))
            .iter()
            .all(|warning| warning.id() != "clients-not-isolated")
    );
}

#[test]
fn a_client_kept_apart_observes_its_network_and_claims_a_leak_said_with_the_provider_s_address() {
    // Research network-isolation §6.1 and §6.5 (roadmap M5.74): a machine
    // that is a client of a network a machine of its project provides and
    // keeps apart observes it, judged by the provider's address there, the
    // one the project tells it; and claims a device that reaches it directly
    // said as an isolation leak, broken by the observer stopped. Partitions:
    // the client (observed and claimed), the provider (neither:
    // it is no client), the network saying `none` (neither).
    let machines = office_with(NAS);
    let files = named(&machines, "files");
    let observed: Vec<(&str, &str)> = files
        .observed_apart()
        .into_iter()
        .map(|(network, provider)| (network.name.value.as_str(), provider))
        .collect();
    assert_eq!(observed, [("lan", "192.168.10.1")]);
    let claims = expectations::derive(files);
    let claim = claims
        .iter()
        .find(|claim| claim.id == "isolation:leak/lan")
        .unwrap_or_else(|| panic!("claimed: {claims:#?}"));
    assert_eq!(
        claim.check,
        Check::IsolationLeakSaid {
            network: "lan".to_owned(),
            provider: "192.168.10.1".to_owned(),
        }
    );
    assert_eq!(claim.origin.field(), "networks.network");
    let expectations::Breaker::Commands { breaks, mends, .. } = &claim.breaker else {
        panic!("broken by commands: {claim:?}");
    };
    assert_eq!(
        (breaks.as_str(), mends.as_str()),
        (
            "systemctl stop atomos-node-isolation.service && systemctl mask --runtime \
             atomos-node-isolation.service",
            "systemctl unmask --runtime atomos-node-isolation.service && systemctl start \
             atomos-node-isolation.service"
        )
    );
    // Confined and running, as every daemon of atomos's own is claimed.
    for id in [
        "hardening:confined/atomos-node-isolation.service",
        "hardening:running/atomos-node-isolation.service",
    ] {
        assert!(claims.iter().any(|claim| claim.id == id), "{id}");
    }
    let gw = named(&machines, "gw");
    assert!(gw.observed_apart().is_empty());
    assert!(
        !expectations::derive(gw)
            .iter()
            .any(|claim| claim.id.starts_with("isolation:leak/"))
    );
    let together = OFFICE.replace("    vlan: 10\n", "    vlan: 10\n    isolation: none\n");
    let machines = office_of(&together, &[("gw", ROUTER), ("files", NAS)]).expect("assembles");
    let files = named(&machines, "files");
    assert!(files.observed_apart().is_empty());
}

#[test]
fn a_client_is_told_the_hardware_address_its_provider_s_socket_is_named_by() {
    // The brief's provider set (roadmap M5.74): any address the build knows
    // the provider answers with -- its socket named by its card (Q-119) --
    // is told to the client, which judges every neighbour by it alone; a
    // provider whose socket names no card tells none, and the client
    // learns it from the kernel. Partition over the provider's socket.
    let named_card = format!(
        "{}adapters:\n  - adapter: \"52:54:00:00:10:01\"\n    bus: pci\n",
        ROUTER.replace(
            "    role: provider\n",
            "    role: provider\n    socket: \"52:54:00:00:10:01\"\n    tagged: false\n",
        )
    );
    for (router, told) in [
        (named_card.as_str(), Some("52:54:00:00:10:01")),
        (ROUTER, None),
    ] {
        let machines = office_of(OFFICE, &[("gw", router), ("files", NAS)]).expect("assembles");
        let files = named(&machines, "files");
        let lan = files
            .networks
            .iter()
            .find(|network| network.name.value == "lan")
            .expect("on lan");
        assert_eq!(
            lan.named_by.as_ref().and_then(|by| by.hardware.as_deref()),
            told,
            "{router}"
        );
    }
}
