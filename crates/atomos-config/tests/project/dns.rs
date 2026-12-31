// SPDX-License-Identifier: Apache-2.0

//! The name a machine asks of the network another machine runs.

use super::{BOUND_DESK, DESK, KIOSK, ROUTER, SERVER, office, routed};

#[test]
fn a_machine_on_two_of_a_router_s_networks_asks_its_name_of_it_once() {
    // The service that reads Kea's leases gives a name to one lease, the
    // first to ask for it while it lasts: the desk's name is answered with
    // its address on whichever of the two that is.
    let machines = routed(
        "networks:\n  - network: lan\n    role: consumer\n    address: dhcp\n    way_out: true\n    \
         socket: \"52:54:00:00:32:01\"\n    tagged: false\n  - network: guests\n    role: \
         consumer\n    address: dhcp\n    socket: \"52:54:00:00:32:01\"\n    tagged: true\n",
    )
    .expect("assembles");
    let named: Vec<(String, String)> = atomos_config::expectations::derive(&machines[1])
        .into_iter()
        .filter(|claim| claim.id.starts_with("networks:named/"))
        .map(|claim| {
            let atomos_config::expectations::Check::CommandSucceeds { argv } = claim.check else {
                panic!("a command: {:?}", claim.check);
            };
            (
                String::from(claim.id),
                argv.last().cloned().unwrap_or_default(),
            )
        })
        .collect();
    assert_eq!(named.len(), 1, "{named:?}");
    assert_eq!(named[0].0, "networks:named/lan");
    assert!(
        named[0].1.contains("echo 'nameserver 192.168.10.1' > ")
            && named[0].1.contains("for d in 'lan' 'guests';"),
        "{named:?}"
    );
}

#[test]
fn a_machine_by_dhcp_whose_card_is_not_known_asks_no_name_the_router_gives_nobody() {
    // The router binds a machine's name to the hardware address its file
    // names its socket by (decision 0076): a desk whose socket the
    // installer names has a name no client is given, itself included.
    let machines = office(&[
        ("gw", ROUTER),
        ("files", SERVER),
        ("desk", DESK),
        ("kiosk", KIOSK),
    ])
    .expect("the office assembles");
    assert!(
        atomos_config::expectations::derive(&machines[2])
            .iter()
            .all(|claim| !claim.id.starts_with("networks:named/")),
        "the desk asks nothing"
    );
    let desk = &machines[0].networks[0].neighbours[1];
    assert_eq!(
        (desk.name.as_str(), desk.hardware.as_deref()),
        ("desk", None)
    );
}

#[test]
fn a_machine_asks_its_own_name_of_the_network_another_runs() {
    let machines = office(&[
        ("gw", ROUTER),
        ("files", SERVER),
        ("desk", BOUND_DESK),
        ("kiosk", KIOSK),
    ])
    .expect("the office assembles");
    // The router knows the desk by its card.
    let desk = &machines[0].networks[0].neighbours[1];
    assert_eq!(
        (desk.name.as_str(), desk.hardware.as_deref()),
        ("desk", Some("52:54:00:00:32:01"))
    );
    // Every machine on `lan` but the router, which answers it -- a class's
    // device by the lease its own name is on -- and `uplink` is nobody's in
    // the project.
    let named: Vec<(&str, Vec<String>)> = machines
        .iter()
        .map(|machine| {
            (
                machine.name.value.host_name(),
                atomos_config::expectations::derive(machine)
                    .into_iter()
                    .filter(|claim| claim.id.starts_with("networks:named/"))
                    .map(|claim| String::from(claim.id))
                    .collect(),
            )
        })
        .collect();
    assert_eq!(
        named,
        [
            ("gw", vec![]),
            ("files", vec!["networks:named/lan".to_owned()]),
            ("desk", vec!["networks:named/lan".to_owned()]),
            ("kiosk", vec!["networks:named/lan".to_owned()]),
        ]
    );
    let claim = atomos_config::expectations::derive(&machines[2])
        .into_iter()
        .find(|claim| claim.id == "networks:named/lan")
        .expect("the desk's claim");
    // Said of the router's entry, which answers it.
    assert_eq!(
        (
            claim.origin.file(),
            claim.origin.field(),
            claim.origin.line()
        ),
        (
            "atomos.project.yaml: ".to_owned(),
            "machines.name",
            Some(15)
        )
    );
    let atomos_config::expectations::Check::CommandSucceeds { argv } = &claim.check else {
        panic!("a command: {:?}", claim.check);
    };
    // Asked of the router's address on `lan`, the network's resolver.
    let asked = argv.last().expect("a script");
    assert!(
        asked.contains("echo 'nameserver 192.168.10.1' > ")
            && asked.contains("ahostsv4 'desk.office.example.com'")
            && asked.contains("for d in 'lan';"),
        "{argv:?}"
    );
    // A class's device asks by the name it made itself at boot, as its
    // lease's name is answered: qualified with the network's own domain
    // alone (decision 0076), which the router tells it.
    assert_eq!(
        machines[3].networks[0]
            .named_by
            .as_ref()
            .and_then(|runs| runs.domain.as_deref()),
        Some("lan.office.example.com")
    );
    let kiosk = atomos_config::expectations::derive(&machines[3])
        .into_iter()
        .find(|claim| claim.id == "networks:named/lan")
        .expect("the kiosk's claim");
    let atomos_config::expectations::Check::CommandSucceeds { argv } = &kiosk.check else {
        panic!("a command: {:?}", kiosk.check);
    };
    assert!(
        argv.last().is_some_and(
            |asked| asked.contains("ahostsv4 \"$(hostname)\".'lan.office.example.com' |")
        ),
        "{argv:?}"
    );
}

#[test]
fn a_name_is_asked_unqualified_of_a_single_machine_of_no_domain_alone() {
    let mut machines = office(&[
        ("gw", ROUTER),
        ("files", SERVER),
        ("desk", BOUND_DESK),
        ("kiosk", KIOSK),
    ])
    .expect("the office assembles");
    // Told no domain, a device has no name the router answers: nothing to
    // ask -- its bare name is no lease's. A single machine of no domain
    // asks its bare name, which the router is told.
    if let Some(runs) = machines[3].networks[0].named_by.as_mut() {
        runs.domain = None;
    }
    assert!(
        atomos_config::expectations::derive(&machines[3])
            .iter()
            .all(|claim| !claim.id.starts_with("networks:named/")),
        "a device asks no bare name"
    );
    machines[2].domain = None;
    let bare = atomos_config::expectations::derive(&machines[2])
        .into_iter()
        .find(|claim| claim.id == "networks:named/lan")
        .expect("the desk's claim");
    let atomos_config::expectations::Check::CommandSucceeds { argv } = &bare.check else {
        panic!("a command: {:?}", bare.check);
    };
    assert!(
        argv.last()
            .is_some_and(|asked| asked.contains("ahostsv4 'desk' |")),
        "{argv:?}"
    );
}

/// The office's machines, the router's on `lan` with a pool, and the
/// router's claims of what its leases are named (decision 0076).
fn lease_name_claims() -> (
    Vec<atomos_config::schema::Config>,
    Vec<atomos_config::expectations::Expectation>,
) {
    let machines = office(&[
        ("gw", ROUTER),
        ("files", SERVER),
        ("desk", BOUND_DESK),
        ("kiosk", KIOSK),
    ])
    .expect("the office assembles");
    let claims = atomos_config::expectations::derive(&machines[0])
        .into_iter()
        .filter(|claim| claim.id.starts_with("networks:lease_name"))
        .collect();
    (machines, claims)
}

#[test]
fn a_router_s_clients_are_asked_for_names_nobody_may_take() {
    use atomos_config::expectations::{ASKING, Check, HELD, PUBLISHED, RELOADED, wire};

    // Decision 0076: a client on `lan` is named under its subdomain, never
    // under the instance's domain where a public name is; and is never
    // given wpad, the desk's name -- bound to its card -- or a name another
    // lease holds; each asked for by the prober as a client. And a name a
    // client keeps is answered still once the resolver was reloaded.
    let (machines, claims) = lease_name_claims();
    let asked: Vec<(&str, &Check)> = claims
        .iter()
        .map(|claim| (claim.id.as_str(), &claim.check))
        .collect();
    let refused = |name: &str, asking: &str, holder: Option<&str>| Check::NameRefused {
        network: "lan".to_owned(),
        name: name.to_owned(),
        asking: asking.to_owned(),
        holder: holder.map(str::to_owned),
    };
    assert_eq!(
        asked,
        [
            (
                "networks:lease_name_in_its_subdomain/lan",
                &refused(
                    &format!("{PUBLISHED}.office.example.com"),
                    ASKING.published,
                    None
                )
            ),
            (
                "networks:lease_name_never_given/lan",
                &refused("wpad.lan.office.example.com", ASKING.never_given, None)
            ),
            (
                "networks:lease_name_reserved/lan/desk",
                &refused("desk.lan.office.example.com", ASKING.reserved, None)
            ),
            (
                "networks:lease_name_held/lan",
                &refused(
                    &format!("{HELD}.lan.office.example.com"),
                    ASKING.held,
                    Some(ASKING.holding)
                )
            ),
            (
                "networks:lease_names_reloaded/lan",
                &Check::NamesReloaded {
                    network: "lan".to_owned(),
                    name: format!("{RELOADED}.lan.office.example.com"),
                    asking: ASKING.reloaded.to_owned(),
                }
            ),
        ]
    );
    // Each claim a client of its own, so that the claims are asked beside
    // each other: no address asks for two names, and none holds one another
    // asks for.
    let mut addresses = [
        ASKING.holding,
        ASKING.held,
        ASKING.published,
        ASKING.never_given,
        ASKING.reserved,
        ASKING.reloaded,
    ];
    addresses.sort_unstable();
    assert!(
        addresses.windows(2).all(|pair| pair[0] != pair[1]),
        "{addresses:?}"
    );
    // From the network's pool, and the desk's entry in the project.
    let origins: Vec<(&str, Option<u64>)> = claims
        .iter()
        .map(|claim| (claim.origin.field(), claim.origin.line()))
        .collect();
    assert_eq!(origins[0].0, "networks.dhcp");
    assert_eq!(origins[1].0, "networks.dhcp");
    assert_eq!(origins[2], ("machines.name", Some(19)));
    assert_eq!(origins[3].0, "networks.dhcp");
    assert_eq!(origins[4].0, "networks.dhcp");
    // The prober is told which of its addresses asks: the claim's own,
    // after the one that holds the name where it is to be held.
    let line = wire::write(&claims);
    assert!(
        line.contains(&format!(
            "\tname-refused\tlan\t{PUBLISHED}.office.example.com\t{}\n",
            ASKING.published
        )) && line.contains(&format!(
            "\tname-refused\tlan\twpad.lan.office.example.com\t{}\n",
            ASKING.never_given
        )) && line.contains(&format!(
            "\tname-refused\tlan\tdesk.lan.office.example.com\t{}\n",
            ASKING.reserved
        )) && line.contains(&format!(
            "\tname-held\tlan\t{HELD}.lan.office.example.com\t{}\t{}\n",
            ASKING.holding, ASKING.held
        )) && line.contains(&format!(
            "\tnames-reloaded\tlan\t{RELOADED}.lan.office.example.com\t{}\n",
            ASKING.reloaded
        )),
        "{line}"
    );
    // A network without a pool hands out no name, and a machine that runs
    // none asks nothing.
    assert!(
        atomos_config::expectations::derive(&machines[1])
            .iter()
            .all(|claim| !claim.id.starts_with("networks:lease_name")),
    );
}

#[test]
fn a_router_s_lease_name_claims_are_broken_through_the_network_s_names_file() {
    use atomos_config::expectations::{ASKING, Breaker, HELD};
    use atomos_test_world::answer::Outcome;

    let (_, claims) = lease_name_claims();
    // Broken through the network's file, kept aside and put back.
    let file = "'/etc/atomos/lease-names/lan.conf'";
    let breakers: Vec<(&str, &str)> = claims
        .iter()
        .map(|claim| {
            let Breaker::Commands {
                breaks,
                mends,
                outcome,
            } = &claim.breaker
            else {
                panic!("commands: {:?}", claim.breaker);
            };
            assert_eq!(*outcome, Outcome::Otherwise, "{}", claim.id);
            (breaks.as_str(), mends.as_str())
        })
        .collect();
    let kept = "/run/atomos-broken-lease-names.conf";
    // A name moved out of its subdomain is moved in Kea's subnet as well,
    // which qualifies the lease with it, and Kea started again on both.
    let subnet = "'/etc/kea/subnets/lan.json'";
    let kept_subnet = "/run/atomos-broken-kea-subnet.json";
    let restart = "systemctl restart 'atomos-kea@lan.service'";
    assert_eq!(
        breakers,
        [
            (
                format!(
                    "cp -p {file} {kept} && cp -p {subnet} {kept_subnet} && sed -i \
                     's/^\\(network .*\\) lan\\.office\\.example\\.com *$/\\1 \
                     office.example.com/' {file} && grep -q '^network .* \
                     office\\.example\\.com$' {file} && sed -i \
                     's/\\(\"ddns-qualifying-suffix\": \"\\)lan\\.office\\.example\\.com\"/\\1\
                     office.example.com\"/' {subnet} && grep -qF '\"ddns-qualifying-suffix\": \
                     \"office.example.com\"' {subnet} && {restart}"
                )
                .as_str(),
                format!("mv {kept} {file} && mv {kept_subnet} {subnet} && {restart}").as_str()
            ),
            (
                format!("cp -p {file} {kept} && sed -i '/^refused wpad$/d' {file}").as_str(),
                format!("mv {kept} {file}").as_str()
            ),
            (
                format!(
                    "cp -p {file} {kept} && sed -i 's/^reserved desk\\.lan\\.office\\.example\\.com \
                     .*$/reserved desk.lan.office.example.com {}/' {file}",
                    ASKING.reserved
                )
                .as_str(),
                format!("mv {kept} {file}").as_str()
            ),
            (
                format!(
                    "cp -p {file} {kept} && echo 'reserved {HELD}.lan.office.example.com {}' >> \
                     {file}",
                    ASKING.held
                )
                .as_str(),
                format!("mv {kept} {file}").as_str()
            ),
            // The service that names the leases deaf to the reload the
            // resolver's propagates to it, through a drop-in of the
            // breaker's; mended, started again, which tells every name.
            (
                "mkdir -p '/run/systemd/system/atomos-lease-names.service.d' && printf %s \
                 '[Service]\nReloadSignal=SIGWINCH\nTimeoutStartSec=5\n' > \
                 '/run/systemd/system/atomos-lease-names.service.d/atomos-broken.conf' && \
                 systemctl daemon-reload",
                "rm '/run/systemd/system/atomos-lease-names.service.d/atomos-broken.conf' && \
                 systemctl daemon-reload && systemctl restart 'atomos-lease-names.service'"
            ),
        ]
    );
}

#[test]
fn the_wires_claim_names_the_resolver_of_the_project_s_machine_that_runs_a_network_alone() {
    // Verifies: STD-SEC-59
    // Class: P.
    // The `dns-project` row's declaration (Q-634, M5.132): a machine asks
    // the resolver of its project's router on the network the two share,
    // and the claim of its wires names that address -- nobody's else.
    // Technique: equivalence partitioning of the office's machines -- the
    // router, which runs `lan` and joins `uplink`, nobody's in the project;
    // a server at a fixed address and a desk by DHCP on `lan` -- and a
    // breaker: the server's network run by a router of no project of its
    // (oracle: the project's derivation, `networks.named_by`).
    use atomos_config::expectations::traffic::{CLAIM, NamesAsked};
    let mut machines = office(&[
        ("gw", ROUTER),
        ("files", SERVER),
        ("desk", BOUND_DESK),
        ("kiosk", KIOSK),
    ])
    .expect("the office assembles");
    let declared = |machine: &atomos_config::schema::Config| {
        let claim = atomos_config::expectations::derive(machine)
            .into_iter()
            .find(|claim| claim.id == CLAIM)
            .expect("the wires' claim");
        let atomos_config::expectations::Check::WiresEncrypted(declared) = claim.check else {
            panic!("the wires' claim: {:?}", claim.check);
        };
        (declared.names, declared.project_resolvers)
    };
    let router = std::net::Ipv4Addr::new(192, 168, 10, 1);
    assert_eq!(
        machines.iter().map(declared).collect::<Vec<_>>(),
        [
            (NamesAsked::OverTls, vec![]),
            (NamesAsked::OfTheNetwork, vec![router]),
            (NamesAsked::OfTheNetwork, vec![router]),
            (NamesAsked::OfTheNetwork, vec![router]),
        ]
    );
    // Breaker: the network run by a router of no project of the server's.
    machines[1].networks[0].named_by = None;
    assert_eq!(declared(&machines[1]).1, Vec::<std::net::Ipv4Addr>::new());
}

#[test]
fn a_machine_that_runs_its_own_resolver_asks_the_project_s_for_the_project_s_zones_alone() {
    // Verifies: STD-SEC-59
    // Class: P.
    // The way of asking names the wires' claim declares is the machine's
    // own (`Config::resolution`): a server that provides no network but
    // forwards to the resolvers its `dns` block names runs a resolver of
    // its own, asks over TLS, and asks the project's router on `lan` for
    // the project's names alone -- the instance's domain and `lan`'s
    // reverse zone (the owner's answer of 2026-12-22 to item 11.8).
    // Technique: equivalence partitioning by resolution, against
    // `of-the-network` above (oracle: `Config::project_zones`).
    let machines = office(&[
        ("gw", ROUTER),
        (
            "files",
            &format!(
                "{SERVER}  - network: uplink\n    role: consumer\n    address: dhcp\n\
                 dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n"
            ),
        ),
        ("desk", BOUND_DESK),
        ("kiosk", KIOSK),
    ])
    .expect("the office assembles");
    let claim = atomos_config::expectations::derive(&machines[1])
        .into_iter()
        .find(|claim| claim.id == atomos_config::expectations::traffic::CLAIM)
        .expect("the wires' claim");
    let atomos_config::expectations::Check::WiresEncrypted(declared) = claim.check else {
        panic!("the wires' claim: {:?}", claim.check);
    };
    assert_eq!(
        (
            declared.names,
            declared.project_resolvers,
            declared.project_zones
        ),
        (
            atomos_config::expectations::traffic::NamesAsked::OverTls,
            vec![std::net::Ipv4Addr::new(192, 168, 10, 1)],
            vec![
                "10.168.192.in-addr.arpa".to_owned(),
                "office.example.com".to_owned()
            ]
        )
    );
}

/// Verifies: REQ-UNBOUND-6. Technique: partition. Oracle: specification.
///
/// A machine that asks over TLS and asks the project's router for the
/// project's names in the clear by design claims nothing else leaves for
/// port 53: the claim neither cuts nor counts what goes to the project's
/// resolver, so that a client's question of a project's name, forwarded
/// meanwhile, reads as no leak. Partitioned by a machine with the project's
/// zones -- the server on `lan` -- and the same machine with none, its
/// network run by a router of no project of its.
#[test]
fn the_claim_that_nothing_leaves_in_the_clear_lets_the_project_s_resolver_be_asked() {
    let mut machines = office(&[
        ("gw", ROUTER),
        (
            "files",
            &format!(
                "{SERVER}  - network: uplink\n    role: consumer\n    address: dhcp\n\
                 dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n"
            ),
        ),
        ("desk", BOUND_DESK),
        ("kiosk", KIOSK),
    ])
    .expect("the office assembles");
    let command = |machine: &atomos_config::schema::Config| {
        let claim = atomos_config::expectations::derive(machine)
            .into_iter()
            .find(|claim| claim.id == "dns:nothing_in_the_clear")
            .expect("claimed");
        let atomos_config::expectations::Check::CommandSucceeds { argv } = claim.check else {
            panic!("{:?}", claim.check);
        };
        argv[5].clone()
    };
    let asking = command(&machines[1]);
    for rule in [
        "out oifname != lo ip daddr != { 192.168.10.1 } meta l4proto '{ tcp, udp }' th dport 53 \
         counter name clear drop",
        "out oifname != lo ip daddr != { 192.168.10.1 } tcp dport 853 reject with tcp reset",
    ] {
        assert!(asking.contains(rule), "{rule}\nin {asking}");
    }
    // Breaker: no project's router runs its network, so it asks no
    // project's resolver, and nothing is let pass.
    machines[1].networks[0].named_by = None;
    let alone = command(&machines[1]);
    for rule in [
        "out oifname != lo meta l4proto '{ tcp, udp }' th dport 53 counter name clear drop",
        "out oifname != lo tcp dport 853 reject with tcp reset",
    ] {
        assert!(alone.contains(rule), "{rule}\nin {alone}");
    }
}
