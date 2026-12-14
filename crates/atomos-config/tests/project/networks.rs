// SPDX-License-Identifier: Apache-2.0

//! The networks across a project: ranges, addresses, VLANs and names that
//! two machines or two networks cannot share.

use atomos_config::error::Error;
use atomos_config::project;

use super::{
    DESK, KIOSK, LINKED, PROJECT, ROUTER, SERVER, TUNNEL_END, TUNNELLED, assembled, office,
    office_testing, on_lan, read, router, two_sites_and,
};
use crate::common::caveats::former_spellings;
use crate::common::projects::machine;

/// What a project was refused for, where it was a contradiction.
fn contradicted<T: std::fmt::Debug>(
    result: Result<T, Error>,
) -> atomos_config::error::Contradiction {
    match result {
        Err(Error::Contradiction(contradiction)) => *contradiction,
        other => panic!("expected a contradiction, got {other:?}"),
    }
}

/// [`PROJECT`] with `network` declared after its others.
fn with_a_network(network: &str) -> Result<project::Project, Error> {
    project::read(
        "atomos.project.yaml",
        &PROJECT.replacen("machines:\n", &format!("{network}machines:\n"), 1),
    )
}

#[test]
fn two_networks_whose_ranges_overlap_are_refused_across_the_project() {
    let refused = contradicted(with_a_network(
        "  - name: guests\n    range: 192.168.10.128/25\n    vlan: 20\n",
    ));
    assert_eq!(refused.path, "atomos.project.yaml");
    assert_eq!(
        refused.problem,
        "the networks \"lan\" and \"guests\" cover the same addresses"
    );
    assert_eq!(
        (
            refused.primary.field.as_str(),
            refused.primary.location.line
        ),
        ("networks.range", 15)
    );
    assert_eq!(
        (
            refused.related[0].field.as_str(),
            refused.related[0].location.line
        ),
        ("networks.range", 10)
    );
    assert!(refused.remedy.contains("a range of its own"), "{refused}");
    // The wider range written second holds the first as well.
    let wider = contradicted(with_a_network(
        "  - name: guests\n    range: 192.168.0.0/16\n    vlan: 20\n",
    ));
    assert_eq!(wider.primary.location.line, 15, "{wider}");
    // Two sites' networks, linked: the tunnel between them routes by address.
    let linked = contradicted(two_sites_and(
        "  - name: lab-ham\n    range: 192.168.10.0/24\n    vlan: 30\n",
        LINKED,
        &router("lan-ber", "uplink-ber", "dhcp"),
        &router("lan-ham", "uplink-ham", "dhcp"),
    ));
    assert_eq!(
        linked.problem,
        "the networks \"lan-ber\" and \"lab-ham\" cover the same addresses"
    );
    // Next to it, a range apart.
    with_a_network("  - name: guests\n    range: 192.168.11.0/24\n    vlan: 20\n")
        .expect("a range apart");
}

#[test]
fn one_subdomain_on_two_networks_is_refused_across_the_project() {
    let refused = contradicted(with_a_network(
        "  - name: guests\n    range: 192.168.20.0/24\n    vlan: 20\n    subdomain: lan\n",
    ));
    assert_eq!(refused.path, "atomos.project.yaml");
    assert_eq!(
        refused.problem,
        "two networks answer under \"lan\": \"lan\" and \"guests\""
    );
    assert_eq!(
        (
            refused.primary.field.as_str(),
            refused.primary.location.line
        ),
        ("networks.subdomain", 17)
    );
    assert_eq!(
        (
            refused.related[0].field.as_str(),
            refused.related[0].location.line
        ),
        ("networks.subdomain", 12)
    );
    assert!(
        refused.remedy.contains("a subdomain of its own"),
        "{refused}"
    );
    // Next to it, a subdomain of its own.
    with_a_network(
        "  - name: guests\n    range: 192.168.20.0/24\n    vlan: 20\n    subdomain: guests\n",
    )
    .expect("a subdomain apart");
}

#[test]
fn a_network_that_hands_addresses_out_answers_under_its_name_across_the_project() {
    // Decision 0076: guests declares no subdomain and hands addresses out, so
    // its clients are named under guests -- which visitors declares too.
    let refused = contradicted(with_a_network(
        "  - name: guests\n    range: 192.168.20.0/24\n    vlan: 20\n    \
         dhcp: 192.168.20.100-192.168.20.200\n  - name: visitors\n    \
         range: 192.168.30.0/24\n    vlan: 30\n    subdomain: guests\n",
    ));
    assert_eq!(
        refused.problem,
        "two networks answer under \"guests\": \"guests\" and \"visitors\""
    );
    assert_eq!(
        (
            refused.primary.field.as_str(),
            refused.primary.location.line
        ),
        ("networks.subdomain", 21)
    );
    assert_eq!(
        (
            refused.related[0].field.as_str(),
            refused.related[0].location.line
        ),
        ("networks.name", 14)
    );
    assert!(
        refused.remedy.contains("answers under its name"),
        "{refused}"
    );
    // Next to it, a network that hands nothing out has no subdomain of its
    // name, and one that declares its own is under that alone.
    with_a_network(
        "  - name: guests\n    range: 192.168.20.0/24\n    vlan: 20\n  - name: visitors\n    \
         range: 192.168.30.0/24\n    vlan: 30\n    subdomain: guests\n",
    )
    .expect("no pool, no subdomain of its name");
    with_a_network(
        "  - name: guests\n    range: 192.168.20.0/24\n    vlan: 20\n    \
         dhcp: 192.168.20.100-192.168.20.200\n    subdomain: visitors\n  - name: visitors\n    \
         range: 192.168.30.0/24\n    vlan: 30\n    subdomain: guests\n",
    )
    .expect("each under the subdomain it declares");
}

#[test]
fn two_machines_at_one_fixed_address_are_refused_naming_both_files() {
    let desk_at = |address: &str| {
        office(&[
            ("gw", ROUTER),
            ("files", SERVER),
            ("desk", &on_lan(address)),
            ("kiosk", KIOSK),
        ])
    };
    let refused = contradicted(desk_at("192.168.10.5"));
    assert_eq!(refused.path, "desk.atomos.yaml");
    assert_eq!(
        refused.problem,
        "192.168.10.5 is the address of two hosts on \"lan\": the machine files and the \
         machine desk"
    );
    assert_eq!(
        (
            refused.primary.field.as_str(),
            refused.primary.location.line
        ),
        ("networks.address", 4)
    );
    assert_eq!(
        (
            refused.related[0].field.as_str(),
            refused.related[0].location.line
        ),
        ("files.atomos.yaml: networks.address", 4)
    );
    assert!(
        refused.remedy.contains("an address of its own"),
        "{refused}"
    );
    // Next to it, the next host.
    desk_at("192.168.10.6").expect("an address of its own");
}

#[test]
fn a_machine_at_its_provider_s_address_is_refused_naming_both() {
    let files_at = |router: &str, address: &str| {
        office(&[
            ("gw", router),
            ("files", &on_lan(address)),
            ("desk", DESK),
            ("kiosk", KIOSK),
        ])
    };
    // The provider's address derived, the range's first host: said of the
    // project's line it is derived from.
    let refused = contradicted(files_at(ROUTER, "192.168.10.1"));
    assert_eq!(refused.path, "files.atomos.yaml");
    assert_eq!(
        refused.problem,
        "192.168.10.1 is the address of two hosts on \"lan\": the provider gw and the machine \
         files"
    );
    assert_eq!(
        (
            refused.primary.field.as_str(),
            refused.primary.location.line
        ),
        ("networks.address", 4)
    );
    assert_eq!(
        (
            refused.related[0].field.as_str(),
            refused.related[0].location.line
        ),
        ("atomos.project.yaml: networks.range", 10)
    );
    assert!(
        refused.related[0].note.contains("gw provides \"lan\""),
        "{refused}"
    );
    assert!(
        refused.remedy.contains("the gateway, resolver and clock"),
        "{refused}"
    );
    // The provider's address written in its own file.
    let written = ROUTER.replacen(
        "    role: provider\n",
        "    role: provider\n    address: 192.168.10.254\n",
        1,
    );
    let refused = contradicted(files_at(&written, "192.168.10.254"));
    assert_eq!(
        (
            refused.related[0].field.as_str(),
            refused.related[0].location.line
        ),
        ("gw.atomos.yaml: networks.address", 4)
    );
    assert!(
        refused.related[0]
            .note
            .contains("gw provides \"lan\" at it"),
        "{refused}"
    );
    // Next to it: the first host is free where the provider writes another.
    files_at(&written, "192.168.10.1").expect("the first host is nobody's");
}

#[test]
fn a_fixed_address_in_the_run_its_provider_hands_out_is_refused() {
    let desk_at = |address: &str| {
        office(&[
            ("gw", ROUTER),
            ("files", SERVER),
            ("desk", &on_lan(address)),
            ("kiosk", KIOSK),
        ])
    };
    for address in ["192.168.10.100", "192.168.10.150", "192.168.10.200"] {
        let refused = contradicted(desk_at(address));
        assert_eq!(refused.path, "desk.atomos.yaml");
        assert_eq!(
            refused.problem,
            format!(
                "the machine desk holds {address} on \"lan\", in the run of addresses its \
                 provider hands out"
            )
        );
        assert_eq!(
            (
                refused.primary.field.as_str(),
                refused.primary.location.line
            ),
            ("networks.address", 4)
        );
        assert_eq!(
            (
                refused.related[0].field.as_str(),
                refused.related[0].location.line
            ),
            ("atomos.project.yaml: networks.dhcp", 13)
        );
        assert!(
            refused
                .remedy
                .contains("write an address outside 192.168.10.100-192.168.10.200"),
            "{refused}"
        );
    }
    // Next to it, either side of the run.
    for address in ["192.168.10.99", "192.168.10.201"] {
        desk_at(address).expect("outside the run");
    }
}

#[test]
fn a_machine_at_a_tunnel_s_peer_s_address_is_refused_naming_both() {
    let files_at = |address: &str| {
        assembled(
            TUNNELLED,
            &[
                TUNNEL_END,
                &format!(
                    "networks:\n  - network: vpn\n    role: consumer\n    address: {address}\n"
                ),
            ],
        )
    };
    let refused = contradicted(files_at("10.99.0.2"));
    assert_eq!(refused.path, "files.atomos.yaml");
    assert_eq!(
        refused.problem,
        "10.99.0.2 is the address of two hosts on \"vpn\": the WireGuard peer sensor-hall and \
         the machine files"
    );
    assert_eq!(
        (
            refused.primary.field.as_str(),
            refused.primary.location.line
        ),
        ("networks.address", 4)
    );
    assert_eq!(
        (
            refused.related[0].field.as_str(),
            refused.related[0].location.line
        ),
        ("atomos.project.yaml: networks.wireguard.peers.address", 15)
    );
    assert!(
        refused.remedy.contains("a peer sends from its address"),
        "{refused}"
    );
    // Next to it, the next host.
    files_at("10.99.0.3").expect("an address of its own");
}

/// Two sites, each on a line of a provider that asks for VLAN 7 and with a
/// network on VLAN 10 that its router runs; and `lab`, a machine at Berlin
/// that runs `lab-ber` on `lab_vlan`.
fn two_sites_on_vlans(lab_vlan: u16) -> Result<Vec<atomos_config::schema::Config>, Error> {
    let source = format!(
        "\
name: office
domain: office.example.com
sites:
  - name: berlin
    timezone: Europe/Berlin
  - name: hamburg
    timezone: Europe/Berlin
networks:
  - name: uplink-ber
    internet: exposed
    vlan: 7
  - name: uplink-ham
    internet: exposed
    vlan: 7
  - name: lan-ber
    range: 192.168.10.0/24
    vlan: 10
  - name: lan-ham
    range: 192.168.20.0/24
    vlan: 10
  - name: lab-ber
    range: 192.168.30.0/24
    vlan: {lab_vlan}
machines:
  - name: gw-berlin
    site: berlin
    instances: one
  - name: gw-hamburg
    site: hamburg
    instances: one
  - name: lab
    site: berlin
    instances: one
"
    );
    assembled(
        &source,
        &[
            &router("lan-ber", "uplink-ber", "dhcp"),
            &router("lan-ham", "uplink-ham", "dhcp"),
            &router("lab-ber", "uplink-ber", "dhcp"),
        ],
    )
}

#[test]
fn a_vlan_id_is_one_network_s_among_a_site_s_and_two_sites_may_share_one() {
    // Two sites, each on its own provider's VLAN 7 and with its own VLAN 10:
    // their wires are apart.
    two_sites_on_vlans(30).expect("two sites, each with the same ids");
    // Two networks on one id at one site, run by two of its machines.
    let refused = contradicted(two_sites_on_vlans(10));
    assert_eq!(refused.path, "atomos.project.yaml");
    assert_eq!(
        refused.problem,
        "VLAN 10 is two networks' at the site berlin: \"lan-ber\" and \"lab-ber\""
    );
    assert_eq!(
        (
            refused.primary.field.as_str(),
            refused.primary.location.line
        ),
        ("networks.vlan", 23)
    );
    assert_eq!(
        (
            refused.related[0].field.as_str(),
            refused.related[0].location.line
        ),
        ("networks.vlan", 17)
    );
    assert!(
        refused.primary.note.contains("which lab is on")
            && refused.related[0].note.contains("which gw-berlin is on"),
        "{refused}"
    );
    assert!(refused.remedy.contains("another id"), "{refused}");
    // A machine whose entry names no site is at the project's one.
    let lab = ROUTER.replacen("  - network: lan\n", "  - network: lab\n", 1);
    let one_site = |vlan: u16| {
        assembled(
            &PROJECT.replacen(
                "machines:\n",
                &format!(
                    "  - name: lab\n    range: 192.168.30.0/24\n    vlan: {vlan}\nmachines:\n"
                ),
                1,
            ),
            &[ROUTER, &lab, DESK],
        )
    };
    let refused = contradicted(one_site(10));
    assert_eq!(
        refused.problem,
        "VLAN 10 is two networks' at the site berlin: \"lan\" and \"lab\""
    );
    one_site(30).expect("an id of its own");
}

#[test]
fn a_machine_s_network_named_by_name_is_read_as_its_network() {
    // Q-331: a machine's file names the project's network it is on as
    // `network`; `name`, its former spelling, is read as it.
    let old = machine(
        PROJECT,
        "desk",
        "networks:\n  - name: lan\n    role: consumer\n    address: dhcp\n",
    )
    .expect("the former spelling reads");
    assert_eq!(
        (
            old.networks[0].name.value.as_str(),
            old.networks[0].name.defined.line()
        ),
        ("lan", 2),
        "at the line it is written on"
    );
    assert_eq!(
        former_spellings(&old),
        [
            "networks.name, line 2: `name: lan` is a former spelling, read as `network: lan`; \
          write that instead"
        ]
    );
    let new = machine(PROJECT, "desk", DESK).expect("the spelling it is read as");
    assert_eq!(new.translated, []);
    assert_eq!(former_spellings(&new), Vec::<String>::new());
    // Both, refused as the machine's file is read, naming both lines.
    let project = read();
    let entry = project
        .machines
        .iter()
        .find(|entry| entry.name.value == "desk")
        .expect("an entry");
    let Err(Error::Contradiction(both)) = project::machine(
        "desk.atomos.yaml",
        "networks:\n  - name: lan\n    network: lan\n    role: consumer\n    address: dhcp\n",
        entry,
    ) else {
        panic!("both spellings refused");
    };
    assert_eq!(
        (
            (both.primary.field.as_str(), both.primary.location.line),
            (
                both.related[0].field.as_str(),
                both.related[0].location.line
            )
        ),
        (("networks.name", 2), ("networks.network", 3))
    );
    // Neither: said at what the entry does write.
    let Err(Error::Invalid(neither)) = project::machine(
        "desk.atomos.yaml",
        "networks:\n  - role: consumer\n    address: dhcp\n",
        entry,
    ) else {
        panic!("a network of no name refused");
    };
    assert_eq!(
        (neither.field.as_str(), neither.location.line),
        ("networks.network", 2)
    );
    // The project's own former spellings and the machine's, each said.
    let project = project::read(
        "atomos.project.yaml",
        &PROJECT.replace("    internet: exposed\n", "    public: true\n"),
    )
    .expect("the former spelling reads");
    let entry = project
        .machines
        .iter()
        .find(|entry| entry.name.value == "desk")
        .expect("an entry");
    let file = entry.file();
    let read = project::machine(
        &file,
        "networks:\n  - name: lan\n    role: consumer\n    address: dhcp\n",
        entry,
    )
    .expect("the machine reads");
    let both = project::assemble(&project, "atomos.project.yaml", entry, read, &file)
        .expect("it assembles");
    assert_eq!(
        both.translated
            .iter()
            .map(|translated| translated.written.as_str())
            .collect::<Vec<_>>(),
        ["public: true", "name: lan"]
    );
}

#[test]
fn a_test_s_from_naming_a_machine_is_read_as_the_machine_that_asks_it() {
    let files = [
        ("gw", ROUTER),
        ("files", SERVER),
        ("desk", DESK),
        ("kiosk", KIOSK),
    ];
    let asked = |test: &str| office_testing(&format!("tests:\n  - name: t\n{test}"), &files);
    let desk_of = |machines: &[atomos_config::schema::Config]| {
        machines
            .iter()
            .position(|machine| machine.name.value == "desk")
            .expect("the desk")
    };
    // Q-331: `from` named a network or a machine, and a machine is named by
    // `machine` now; `from` naming one of the project's is read as it.
    let old = asked("    from: desk\n    on: gw\n    port: tcp/22\n").expect("the former spelling");
    let desk = &old[desk_of(&old)];
    assert_eq!(
        desk.asks
            .iter()
            .map(|test| (
                test.name.value.as_str(),
                test.machine.as_ref().map(|machine| machine.value.as_str()),
                test.from.is_none()
            ))
            .collect::<Vec<_>>(),
        [("t", Some("desk"), true)],
        "asked by the desk"
    );
    assert_eq!(
        former_spellings(desk),
        [
            "tests.from, line 25: `from: desk` is a former spelling, read as `machine: desk`; \
          write that instead"
        ]
    );
    let new = asked("    machine: desk\n    on: gw\n    port: tcp/22\n").expect("the spelling");
    assert_eq!(new[desk_of(&new)].asks.len(), 1);
    assert_eq!(former_spellings(&new[desk_of(&new)]), Vec::<String>::new());
    // A network is what `from` names, and stays so.
    let prober = asked("    from: lan\n    on: gw\n    port: tcp/22\n").expect("from a network");
    assert!(prober.iter().all(|machine| machine.translated.is_empty()));
    assert_eq!(
        prober[0]
            .tests
            .iter()
            .map(|test| test.from.as_ref().map(|from| from.value.as_str()))
            .collect::<Vec<_>>(),
        [Some("lan")],
        "the router's own test, asked from the network"
    );
    // Both, refused naming both lines.
    let Err(Error::Contradiction(both)) =
        asked("    from: desk\n    machine: desk\n    on: gw\n    port: tcp/22\n")
    else {
        panic!("both spellings refused");
    };
    assert_eq!(
        (
            (both.primary.field.as_str(), both.primary.location.line),
            (
                both.related[0].field.as_str(),
                both.related[0].location.line
            )
        ),
        (("tests.from", 25), ("tests.machine", 26))
    );
    // A machine the project does not have, and a network beside a machine.
    for (test, field, problem) in [
        (
            "    machine: lan\n    on: gw\n    port: tcp/22\n",
            "tests.machine",
            "a machine the project does not have",
        ),
        (
            "    machine: desk\n    from: lan\n    on: gw\n    port: tcp/22\n",
            "tests.from",
            "a field of a test the prober asks, in one a machine asks",
        ),
    ] {
        let Err(Error::Invalid(refused)) = asked(test) else {
            panic!("{test}: refused");
        };
        assert_eq!(
            (refused.field.as_str(), refused.problem.as_str()),
            (field, problem),
            "{test}"
        );
    }
    // A machine's own test asks on it or from a network: `machine` is the
    // project's.
    let Err(Error::Invalid(own)) = office(&[
        ("gw", ROUTER),
        ("files", SERVER),
        (
            "desk",
            &format!("{DESK}tests:\n  - name: t\n    machine: desk\n    file: /etc/hostname\n"),
        ),
        ("kiosk", KIOSK),
    ]) else {
        panic!("a machine that asks, in its own file");
    };
    assert_eq!(
        (own.field.as_str(), own.location.line),
        ("tests.machine", 7)
    );
}

#[test]
fn a_project_test_s_dhcp_by_a_network_s_range_is_read_as_the_run_it_spans() {
    // Q-331: a test's `dhcp` is `any` or a run of addresses; a network's
    // range, in a project's test as in a machine's, is read as its run and
    // said on the machine it is a test of.
    let files = [
        ("gw", ROUTER),
        ("files", SERVER),
        ("desk", DESK),
        ("kiosk", KIOSK),
    ];
    let asked = |dhcp: &str| {
        office_testing(
            &format!("tests:\n  - name: t\n    on: gw\n    dhcp: {dhcp}\n    from: lan\n"),
            &files,
        )
    };
    let old = asked("192.168.10.0/24").expect("the former spelling");
    let gw = old
        .iter()
        .find(|machine| machine.name.value == "gw")
        .expect("the router");
    assert_eq!(
        gw.tests
            .iter()
            .map(|test| test.dhcp.as_ref().map(|within| within.value.as_str()))
            .collect::<Vec<_>>(),
        [Some("192.168.10.0-192.168.10.255")]
    );
    assert_eq!(
        former_spellings(gw),
        [
            "tests.dhcp, line 26: `dhcp: 192.168.10.0/24` is a former spelling, read as `dhcp: \
             192.168.10.0-192.168.10.255`; write that instead"
        ]
    );
    let new = asked("192.168.10.100-192.168.10.200").expect("the spelling");
    assert!(new.iter().all(|machine| machine.translated.is_empty()));
}

#[test]
fn a_machine_and_a_network_of_one_name_are_refused_naming_both() {
    let Err(Error::Contradiction(both)) = project::read(
        "atomos.project.yaml",
        &PROJECT.replace(
            "  - name: desk\n    instances: many\n",
            "  - name: lan\n    instances: many\n",
        ),
    ) else {
        panic!("one name for two things");
    };
    assert_eq!(both.problem, "\"lan\" names a machine and a network");
    assert_eq!(
        (
            (both.primary.field.as_str(), both.primary.location.line),
            (
                both.related[0].field.as_str(),
                both.related[0].location.line
            )
        ),
        (("machines.name", 20), ("networks.name", 9))
    );
}

#[test]
fn a_subdomain_that_is_a_machine_s_name_is_refused_across_the_project() {
    // Decision 0076: lan's clients would be named under
    // files.office.example.com, the server's own name.
    let refused = contradicted(assembled(
        &PROJECT.replace("subdomain: lan", "subdomain: files"),
        &[ROUTER, SERVER, DESK],
    ));
    assert_eq!(refused.path, "atomos.project.yaml");
    assert_eq!(
        refused.problem,
        "\"lan\" names its clients under files.office.example.com, which is the name of a \
         machine of the project: files.office.example.com"
    );
    assert_eq!(
        (
            refused.primary.field.as_str(),
            refused.primary.location.line
        ),
        ("networks.subdomain", 12)
    );
    assert_eq!(
        (
            refused.related[0].field.as_str(),
            refused.related[0].location.line
        ),
        ("machines.name", 17)
    );
    // A subdomain no machine provides is no zone, and hides nothing.
    assembled(
        &PROJECT.replacen(
            "machines:\n",
            "  - name: guests\n    range: 192.168.20.0/24\n    vlan: 20\n    subdomain: \
             files\nmachines:\n",
            1,
        ),
        &[ROUTER, SERVER, DESK],
    )
    .expect("a subdomain nobody serves");
}

#[test]
fn a_name_another_machine_serves_or_reaches_is_refused_at_a_subdomain() {
    let office = |tests: &str, files: &str, desk: &str| {
        office_testing(
            tests,
            &[
                ("gw", ROUTER),
                ("files", files),
                ("desk", desk),
                ("kiosk", KIOSK),
            ],
        )
    };
    let serving = |name: &str| format!("tests:\n  - name: site\n    tls: {name}\n    from: lan\n");
    // A site the server serves under lan's subdomain, which only leases
    // are answered in: said of the server's own file.
    let refused = contradicted(office(
        "",
        &format!("{SERVER}{}", serving("wiki.lan.office.example.com")),
        DESK,
    ));
    assert_eq!(refused.path, "atomos.project.yaml");
    assert_eq!(refused.primary.field, "networks.subdomain");
    assert_eq!(
        refused.related[0].field, "files.atomos.yaml: tests.tls",
        "{refused}"
    );
    // The router's own check says it of the project's subdomain line and
    // its own file's test.
    let routed = contradicted(office_testing(
        "",
        &[
            (
                "gw",
                &format!("{ROUTER}{}", serving("wiki.lan.office.example.com")),
            ),
            ("files", SERVER),
            ("desk", DESK),
            ("kiosk", KIOSK),
        ],
    ));
    assert_eq!(
        (
            routed.path.as_str(),
            routed.primary.field.as_str(),
            routed.primary.location.line,
            routed.related[0].field.as_str()
        ),
        (
            "atomos.project.yaml",
            "networks.subdomain",
            12,
            "gw.atomos.yaml: tests.tls"
        ),
        "{routed}"
    );
    // The server's own name there is no lease's either: it has an address
    // of its own, and its name is not answered under the subdomain.
    contradicted(office(
        "",
        &format!("{SERVER}{}", serving("files.lan.office.example.com")),
        DESK,
    ));
    // A desk on DHCP is named there by its lease, and a site it serves
    // under its own name is answered.
    office(
        "",
        SERVER,
        &format!("{DESK}{}", serving("desk.lan.office.example.com")),
    )
    .expect("a desk's own name under its network's subdomain");
    // A name a test of the project's asks another machine's resolver for
    // is at the subdomain: said of the project's line.
    let asked = contradicted(office(
        "tests:\n  - name: lan-named\n    resolves: lan.office.example.com\n    address: \
         192.168.10.1\n    machine: desk\n",
        SERVER,
        DESK,
    ));
    assert_eq!(
        (
            asked.related[0].field.as_str(),
            asked.related[0].location.line
        ),
        ("tests.resolves", 25)
    );
    // A site one machine asks of another, below the subdomain, is reached
    // by a lease's name, which is what the zone answers.
    office(
        "tests:\n  - name: wiki-trusted\n    tls: wiki.lan.office.example.com\n    machine: \
         desk\n",
        SERVER,
        DESK,
    )
    .expect("a lease's name, reached");
}

#[test]
fn a_backup_target_at_a_subdomain_is_refused_naming_the_project_s_line() {
    let project = |host: &str| {
        format!(
            "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    timezone: \
             Europe/Berlin\nnetworks:\n  - name: uplink\n    internet: exposed\n  - name: lan\n    \
             range: 192.168.10.0/24\n    vlan: 10\n    dhcp: \
             192.168.10.100-192.168.10.200\nbackups:\n  - name: nas\n    to: \
             sftp://restic@{host}/srv/restic\n    host_key: ssh-ed25519 \
             AAAAC3NzaC1lZDI1NTE5AAAAIExampleOnlyNotAKeyAtAll\nmachines:\n  - name: gw\n    \
             instances: one\n  - name: files\n    instances: one\n"
        )
    };
    let files = format!(
        "{SERVER}vault:\n  unlock: passphrase\nstorage:\n  pools:\n    - name: data\n      \
         disks: 1\n      mirrored: false\n      subvolumes:\n        - name: srv\n          \
         path: /srv\nbackup:\n  to: nas\n  key: vault:backup-ssh\n  repository: \
         vault:backup-repository\n"
    );
    let refused = contradicted(assembled(
        &project("lan.office.example.com"),
        &[ROUTER, &files],
    ));
    assert_eq!(
        (
            refused.related[0].field.as_str(),
            refused.related[0].location.line
        ),
        ("backups.to", 15),
        "{refused}"
    );
    assert!(
        refused
            .problem
            .ends_with("which is the server the machine backs up to: lan.office.example.com"),
        "{refused}"
    );
    assembled(&project("nas.office.example.com"), &[ROUTER, &files])
        .expect("a target beside the subdomain");
}
