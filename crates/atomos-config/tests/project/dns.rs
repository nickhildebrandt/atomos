// SPDX-License-Identifier: Apache-2.0

//! The name a machine asks of the network another machine runs.

use atomos_config::error::Error;

use super::{BOUND_DESK, DESK, KIOSK, ROUTER, SERVER, office, office_of, routed};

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
            (claim.id, argv.last().cloned().unwrap_or_default())
        })
        .collect();
    assert_eq!(named.len(), 1, "{named:?}");
    assert_eq!(named[0].0, "networks:named/lan");
    assert!(
        named[0].1.contains(" @192.168.10.1 ") && named[0].1.contains("for d in 'lan' 'guests';"),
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
                    .map(|claim| claim.id)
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
    // Asked of the router's address on `lan`, the network's resolver, over
    // TLS under its name there (Q-634).
    let asked = argv.last().expect("a script");
    assert!(
        asked.contains(
            "dig +short +time=3 +tries=1 +tls +tls-ca +tls-hostname=gw.lan.office.example.com \
             @192.168.10.1 'desk.office.example.com' A"
        ) && asked.contains("for d in 'lan';"),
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
        argv.last()
            .is_some_and(|asked| asked
                .contains("@192.168.10.1 \"$(hostname)\".'lan.office.example.com' A |")),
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
            .is_some_and(|asked| asked.contains("@192.168.10.1 'desk' A |")),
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
fn every_machine_of_the_project_asks_its_router_over_tls_under_its_name_there() {
    // Verifies: STD-SEC-59
    // Class: P.
    // Q-634 and D-20261224-0545 (from 2027-01-15 always encrypted): a
    // machine on a network its project's router runs, naming no resolvers
    // and running no network, asks its own resolver, which asks the router
    // every name over TLS under the router's name there -- whatever its
    // address on the network -- and its wires' claim declares names asked
    // over TLS alone. Technique: equivalence partitioning of the office's
    // machines -- the router, which runs `lan`; a server at a fixed
    // address and a desk and a kiosk by DHCP on `lan` -- and a breaker: the
    // server's network run by a router of no project of its, where it asks
    // nobody (oracle: the project's derivation, `networks.named_by`).
    use atomos_config::expectations::traffic::{CLAIM, NamesAsked};
    use atomos_config::schema::dns::{Forwarding, ProjectResolver, Resolution};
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
        declared.names
    };
    let router = ProjectResolver {
        address: "192.168.10.1".to_owned(),
        name: "gw.lan.office.example.com".to_owned(),
    };
    assert_eq!(
        machines
            .iter()
            .map(|machine| (
                declared(machine),
                matches!(machine.resolution(), Resolution::Local(Forwarding::Project)),
                machine.project_resolvers()
            ))
            .collect::<Vec<_>>(),
        [
            (NamesAsked::OverTls, false, vec![]),
            (NamesAsked::OverTls, true, vec![router.clone()]),
            (NamesAsked::OverTls, true, vec![router.clone()]),
            (NamesAsked::OverTls, true, vec![router.clone()]),
        ]
    );
    assert_eq!(
        router.forwarded_to(),
        "192.168.10.1@853#gw.lan.office.example.com"
    );
    // Breaker: the network run by a router of no project of the server's.
    machines[1].networks[0].named_by = None;
    assert_eq!(machines[1].project_resolvers(), Vec::new());
    assert!(matches!(machines[1].resolution(), Resolution::Absent));
}

#[test]
fn a_machine_another_s_network_hands_a_resolver_asks_that_one_as_it_is_told() {
    // The project's resolvers alone where every network that tells the
    // machine a resolver is the project's (the coordinator's ruling of
    // 2026-12-28 on the clientdns review's second finding): a server on
    // `lan`, which the router runs, with a DHCP uplink of somebody else's
    // -- whose router may be the one way out the server has -- asks what
    // the uplink hands it, as it did, never the project's router alone,
    // which may have no way out (Q-268). Technique: equivalence
    // partitioning of the networks that tell a resolver -- the project's
    // alone, the project's and another's (oracle: `Config::resolution`).
    use atomos_config::schema::dns::{Forwarding, Resolution};
    let machines = office(&[
        ("gw", ROUTER),
        (
            "files",
            &format!("{SERVER}  - network: uplink\n    role: consumer\n    address: dhcp\n"),
        ),
        ("desk", BOUND_DESK),
        ("kiosk", KIOSK),
    ])
    .expect("the office assembles");
    assert!(
        matches!(machines[1].resolution(), Resolution::Assigned),
        "{:?}",
        machines[1].resolution()
    );
    // Its project's router is known all the same, on the network it runs.
    assert_eq!(machines[1].project_resolvers().len(), 1);
    // The review's own case: the project's LAN isolated -- its router runs
    // it and nothing else, no way out -- and the server's DHCP uplink the one
    // way it has to the internet: it asks what the uplink hands it.
    let isolated = office_of(
        "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    timezone: \
         Europe/Berlin\nnetworks:\n  - name: uplink\n    internet: exposed\n  - name: lan\n    \
         range: 192.168.10.0/24\n    vlan: 10\n    subdomain: lan\n    dhcp: \
         192.168.10.100-192.168.10.200\n\
         machines:\n  - name: gw\n    instances: one\n  - name: files\n    instances: one\n",
        &[
            (
                "gw",
                "networks:\n  - network: lan\n    role: provider\nvault:\n  unlock: passphrase\n",
            ),
            (
                "files",
                &format!("{SERVER}  - network: uplink\n    role: consumer\n    address: dhcp\n"),
            ),
        ],
    )
    .expect("the isolated office assembles");
    assert!(
        matches!(isolated[1].resolution(), Resolution::Assigned),
        "{:?}",
        isolated[1].resolution()
    );
    // The project's network alone: its router, over TLS.
    let alone = office(&[("gw", ROUTER), ("files", SERVER)]).expect("the office assembles");
    assert!(matches!(
        alone[1].resolution(),
        Resolution::Local(Forwarding::Project)
    ));
}

#[test]
fn a_machine_that_runs_its_own_resolver_asks_the_project_s_zones_over_tls_alone() {
    // Verifies: STD-SEC-59
    // Class: P.
    // A server that provides no network but forwards to the resolvers its
    // `dns` block names runs a resolver of its own, asks over TLS, and asks
    // the project's router on `lan` for the project's names -- the
    // instance's domain and `lan`'s reverse zone (the coordinator's decision
    // of 2026-12-22 on item 11.8, which the owner's answer to cp-1
    // confirmed, D-20261231-1858-2) --
    // over TLS under the router's name there (Q-634). Technique:
    // equivalence partitioning by resolution, against the project's alone
    // above (oracle: `Config::project_zones`).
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
    let router = atomos_config::schema::dns::ProjectResolver {
        address: "192.168.10.1".to_owned(),
        name: "gw.lan.office.example.com".to_owned(),
    };
    assert_eq!(
        machines[1]
            .project_zones()
            .into_iter()
            .map(|zone| (zone.zone, zone.resolvers))
            .collect::<Vec<_>>(),
        [
            ("office.example.com".to_owned(), vec![router.clone()]),
            ("10.168.192.in-addr.arpa".to_owned(), vec![router]),
        ]
    );
    // Its own resolver forwards to its block's: the project's are asked
    // for the project's zones alone.
    assert!(matches!(
        machines[1].resolution(),
        atomos_config::schema::dns::Resolution::Local(
            atomos_config::schema::dns::Forwarding::Upstream(_)
        )
    ));
}

/// Verifies: REQ-UNBOUND-6. Technique: partition. Oracle: specification.
///
/// A machine that asks over TLS claims nothing leaves it for port 53 --
/// the project's resolver, which it asks over TLS too (M5.132,
/// D-20261224-0545), as little as any other: the claim cuts and counts
/// every packet to port 53 and resets every connection to port 853, the
/// project's router's included. Partitioned by a machine with the
/// project's zones -- the server on `lan` -- and the same machine with
/// none, its network run by a router of no project of its: one claim.
#[test]
fn the_claim_that_nothing_leaves_in_the_clear_holds_the_project_s_resolver_too() {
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
        "out oifname != lo udp dport 53 counter name clear reject",
        "out oifname != lo tcp dport 53 counter name clear reject with tcp reset",
        "out oifname != lo tcp dport 853 reject with tcp reset",
    ] {
        assert!(asking.contains(rule), "{rule}\nin {asking}");
    }
    // No project's router runs its network, so it asks no project's
    // resolver: the same claim, word for word.
    machines[1].networks[0].named_by = None;
    assert_eq!(command(&machines[1]), asking);
}

#[test]
fn a_machine_that_asks_the_project_alone_claims_a_name_resolved_through_its_own_resolver() {
    // Q-634: a server on `lan` alone, which asks the project's router every
    // name over TLS, claims the whole chain once -- a name asked as every
    // program asks it, of its own resolver, answered with the router's
    // address -- beside `dns:reaches/<address>`, which asks the router
    // straight. Broken by its resolver stopped. A machine told a resolver
    // by somebody else's network claims none of it.
    use atomos_config::expectations::{Breaker, Check, Level, Lookup, Resolver};
    use atomos_test_world::answer::Outcome;
    let alone = office(&[("gw", ROUTER), ("files", SERVER)]).expect("the office assembles");
    let claims = atomos_config::expectations::derive(&alone[1]);
    let claim = claims
        .iter()
        .find(|claim| claim.id == "dns:resolves_by_the_project")
        .expect("claimed");
    assert_eq!(claim.level, Level::Four);
    // Asked by the test daemon itself, of the resolver the machine is told,
    // as the C library asks it: no program's words to read an answer from.
    assert_eq!(
        claim.check,
        Check::ResolvedHere(Lookup {
            name: "gw.lan.office.example.com".to_owned(),
            of: Resolver::Told,
            among: vec!["192.168.10.1".to_owned()],
        })
    );
    let Breaker::Stopped(stopped) = &claim.breaker else {
        panic!("{:?}", claim.breaker);
    };
    assert_eq!(stopped.units, ["unbound.service"]);
    // The resolver stopped, the loopback's port refuses the question.
    assert_eq!(stopped.outcome, Outcome::Refused);
    // And the router asked straight, over TLS under its name, by the test
    // daemon itself: held by an address of the answer's, never by a needle
    // in a program's words -- `dig` named the address where nothing
    // answered (`communications error to 192.168.10.1#853`), which passed
    // the claim while the router served no TLS (the machine test
    // `served_over_tls`, 2026-12-28).
    let reached = claims
        .iter()
        .find(|claim| claim.id == "dns:reaches/192.168.10.1")
        .expect("claimed");
    assert_eq!(
        reached.check,
        Check::ResolvedHere(Lookup {
            name: "gw.lan.office.example.com".to_owned(),
            of: Resolver::OverTls {
                address: "192.168.10.1".to_owned(),
                name: "gw.lan.office.example.com".to_owned(),
            },
            among: vec!["192.168.10.1".to_owned()],
        })
    );
    // Dropped on its way out, the connection is never made: no answer.
    assert!(
        matches!(
            &reached.breaker,
            Breaker::Commands {
                outcome: Outcome::Silent,
                ..
            }
        ),
        "{:?}",
        reached.breaker
    );
    let told = office(&[
        ("gw", ROUTER),
        (
            "files",
            &format!("{SERVER}  - network: uplink\n    role: consumer\n    address: dhcp\n"),
        ),
    ])
    .expect("the office assembles");
    assert!(
        !atomos_config::expectations::derive(&told[1])
            .iter()
            .any(|claim| claim.id == "dns:resolves_by_the_project")
    );
}

#[test]
fn a_machine_on_two_networks_one_router_runs_asks_that_router_alone() {
    // The first finding of the clientdns review as ruled, on a client of
    // two networks the same router runs, each handing it an address: the
    // router is told it once, on the first network, the second its `also`
    // -- and both are the project's, so the client asks the router alone,
    // over TLS (found by the machine test `served_over_tls`, whose client
    // asked as told while the second network read as somebody else's).
    // Technique: equivalence partitioning of how the project's networks
    // are told (oracle: `Config::resolution`).
    use atomos_config::schema::dns::{Forwarding, Resolution};
    let machines = atomos_config::recommended::by_name(
        "name: home\ndomain: home.arpa\nnetworks:\n  - name: private\n    range: \
         192.168.10.0/24\n    vlan: 10\n    dhcp: 192.168.10.100-192.168.10.200\n  - name: \
         guests\n    range: 192.168.20.0/24\n    vlan: 20\n    dhcp: \
         192.168.20.100-192.168.20.200\nmachines:\n  - name: gw\n    instances: one\n  - name: \
         desk\n    instances: one\n",
        &[
            (
                "gw",
                "vault:\n  unlock: passphrase\nnetworks:\n  - network: private\n    role: \
                 provider\n  - network: guests\n    role: provider\n",
            ),
            (
                "desk",
                "networks:\n  - network: private\n    role: consumer\n    address: dhcp\n  - \
                 network: guests\n    role: consumer\n    address: dhcp\n",
            ),
        ],
    )
    .unwrap_or_else(|error| panic!("the project assembles: {}", atomos_error::said(&error)));
    let desk = machines
        .iter()
        .find(|config| config.name.value == "desk")
        .expect("the desk");
    assert!(
        matches!(desk.resolution(), Resolution::Local(Forwarding::Project)),
        "{:?}",
        desk.resolution()
    );
    assert_eq!(desk.project_resolvers().len(), 1);
}

/// Verifies: REQ-CONFIG-336 (a resolver no way out reaches is refused).
/// Technique: equivalence partitioning of a way out -- one the project
/// derives as it is assembled, through a router that routes the machine's
/// network out, against a router that routes nothing out. Oracle: the
/// resolvers the desk keeps, and the refusal at the first one nothing
/// reaches. The desk writes no way out of its own; checked before the
/// project's providers were introduced, its public resolvers were refused
/// as reached by nothing even behind the router that routes it out.
#[test]
fn a_machine_behind_its_site_s_router_forwards_to_the_resolvers_beyond_it() {
    let asking = "networks:\n  - network: lan\n    role: consumer\n    address: dhcp\n\
                  dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n";
    let machines = routed(asking)
        .unwrap_or_else(|error| panic!("the office assembles: {}", atomos_error::said(&error)));
    let upstream: Vec<&str> = machines[1]
        .dns
        .iter()
        .flat_map(|dns| dns.value.upstream.iter())
        .map(|resolver| resolver.value.as_str())
        .collect();
    assert_eq!(upstream, ["9.9.9.9", "149.112.112.112"]);
    // Breaker: a router that routes `lan` nowhere -- no way out to derive.
    let Err(Error::Contradiction(refused)) = office(&[
        ("gw", ROUTER),
        ("files", asking),
        ("desk", BOUND_DESK),
        ("kiosk", KIOSK),
    ]) else {
        panic!("a resolver nothing reaches is refused");
    };
    assert_eq!(refused.primary.field, "dns.upstream");
    assert!(
        refused.problem.contains("\"9.9.9.9\""),
        "{}",
        refused.problem
    );
}
