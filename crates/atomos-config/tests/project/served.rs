// SPDX-License-Identifier: Apache-2.0

//! What atomos serves on a network a machine of the project provides,
//! chosen one by one (roadmap M3.172; the owner, 2026-12-22 20:19), and
//! each network's controls held by one machine of the project, judged over
//! all of them (decision 0276 point 1, CD-F6 (a)).

use std::collections::BTreeSet;

use atomos_config::error::{Contradiction, Error};
use atomos_config::schema::Config;
use atomos_config::schema::dns::{Forwarding, Resolution};
use atomos_config::schema::networks::Served;

/// A router, `gw`, that provides `lan`, and a file server on it; `lan`
/// ending in `served`, what the project says of its services, and the
/// machines listed in `order`.
fn lan_served_project(served: &str, order: &[&str]) -> String {
    let machines = order.iter().fold(String::new(), |mut machines, name| {
        machines.push_str("  - name: ");
        machines.push_str(name);
        machines.push_str("\n    instances: one\n");
        machines
    });
    format!(
        "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    timezone: \
         Europe/Berlin\nnetworks:\n  - name: uplink\n    internet: exposed\n  - name: lan\n    \
         range: 192.168.10.0/24\n    vlan: 10\n{served}machines:\n{machines}"
    )
}

/// The router of [`lan_served_project`].
const GW: &str = "\
networks:
  - network: lan
    role: provider
  - network: uplink
    role: consumer
dns:
  upstream: [9.9.9.9, 149.112.112.112]
vault:
  unlock: passphrase
";

/// `lan`'s run of addresses handed out.
const RUN: &str = "    dhcp: 192.168.10.100-192.168.10.200\n";

/// A machine on `lan` with a service of its own that speaks `spoken` there.
fn serving(spoken: &str) -> String {
    format!(
        "networks:\n  - network: lan\n    role: consumer\nservices:\n  - name: own\n    command: \
         [/usr/sbin/own]\n    speaks: [{spoken}]\n    reachable_from: [lan]\n"
    )
}

/// A machine on `lan` and nothing else.
const PLAIN: &str = "networks:\n  - network: lan\n    role: consumer\n";

/// [`GW`] where `served` leaves out `lan`'s time: its vault holds the
/// clock's certificate (NTS, Q-263), and a router that serves no time keeps
/// no vault for nothing.
fn gateway_text(served: &str) -> String {
    if served.contains("ntp") {
        GW.replace("vault:\n  unlock: passphrase\n", "")
    } else {
        GW.to_owned()
    }
}

/// Every machine of [`lan_served_project`] with `served`, `gw` and `files` from
/// their texts.
fn lan_served_machines(served: &str, files: &str) -> Result<Vec<Config>, Error> {
    atomos_config::recommended::by_name(
        &lan_served_project(served, &["gw", "files"]),
        &[("gw", &gateway_text(served)), ("files", files)],
    )
}

/// The machine called `name` among `machines`.
fn the_machine_called<'a>(machines: &'a [Config], name: &str) -> &'a Config {
    machines
        .iter()
        .find(|config| config.name.value == name)
        .unwrap_or_else(|| panic!("no machine {name}"))
}

/// What the router serves on `lan`.
fn served_on_lan(machines: &[Config]) -> BTreeSet<Served> {
    the_machine_called(machines, "gw")
        .networks
        .iter()
        .find(|network| network.name.value == "lan")
        .map_or_default(atomos_config::schema::networks::Network::served)
}

/// The refusal `result` is, as one contradiction.
fn one_contradiction<T: std::fmt::Debug>(result: Result<T, Error>) -> Contradiction {
    match result {
        Err(Error::Contradiction(contradiction)) => *contradiction,
        other => panic!("expected one contradiction, got {other:?}"),
    }
}

/// Verifies: REQ-RESOURCE-65. Technique: combinatorial -- the run written
/// or not, by every `without` the rules admit of a router that provides
/// `lan` alone (none, `[dns, ntp]`), each of the four; `[ntp]` alone is
/// admitted only beside a network it serves the clock on
/// (`dns_over_tls_is_served_only_where_the_clock_is_served_too`). Oracle:
/// specification (the owner, 20:19 and 20:21: every service by default,
/// each left out on its own; DHCP's switch its run) -- the router serves
/// exactly the services left in, and a machine that only joins serves
/// none.
#[test]
fn a_provided_network_serves_every_service_but_those_left_out() {
    for (run, dhcp) in [(RUN, true), ("", false)] {
        for (without, left_out) in [
            ("", Vec::new()),
            ("    without: [dns, ntp]\n", vec![Served::Dns, Served::Ntp]),
        ] {
            let machines = lan_served_machines(&format!("{run}{without}"), PLAIN)
                .unwrap_or_else(|error| panic!("{run}{without}: {}", atomos_error::said(&error)));
            let expected: BTreeSet<Served> = Served::EVERY
                .into_iter()
                .filter(|service| *service != Served::Dhcp || dhcp)
                .filter(|service| !left_out.contains(service))
                .collect();
            assert_eq!(served_on_lan(&machines), expected, "{run}{without}");
            assert!(
                the_machine_called(&machines, "files")
                    .networks
                    .iter()
                    .all(|network| network.served().is_empty()),
                "{run}{without}"
            );
        }
    }
}

/// Verifies: REQ-RESOURCE-65. Technique: partition -- each way `without`
/// can be written wrong. Oracle: specification (S-CLASS-1, S-CLASS-15,
/// S-CLASS-14, the owner's 20:21 "what depends on each other comes or goes
/// together") -- each refused at its line, saying why.
#[test]
fn a_service_set_written_wrong_is_refused_at_its_line() {
    for (served, field, problem) in [
        (
            "    without: []\n",
            "networks.without",
            "a list that leaves nothing out",
        ),
        (
            "    without: [ntp, ntp]\n",
            "networks.without",
            "the same service twice",
        ),
        (
            "    without: [dhcp]\n",
            "networks.without",
            "DHCP left out by its name",
        ),
        (
            "    without: [dns]\n",
            "networks.without",
            "a service left in whose need is left out",
        ),
        (
            "    subdomain: lan\n    without: [dns, ntp]\n",
            "networks.subdomain",
            "names on a network whose provider answers no names",
        ),
    ] {
        let refused = super::refused(lan_served_machines(&format!("{RUN}{served}"), PLAIN));
        assert_eq!(
            (refused.field.as_str(), refused.problem.as_str()),
            (field, problem),
            "{served}"
        );
    }
    // The need, said with what it is and how to mend it.
    let refused = super::refused(lan_served_machines(
        &format!("{RUN}    without: [dns]\n"),
        PLAIN,
    ));
    assert!(
        [
            "ntp needs dns",
            "certificate",
            "without: [dns, ntp]",
            "taking it out of `without`"
        ]
        .iter()
        .all(|said| refused.remedy.contains(said)),
        "{}",
        refused.remedy
    );
}

/// The machines of [`lan_served_project`] with `served`, and `voice`
/// beside `lan`, every service of atomos served on it: its router [`GW`]
/// provides both, and `files` is [`PLAIN`].
fn with_voice_served(served: &str) -> Result<Vec<Config>, Error> {
    let voice = "  - name: voice\n    range: 10.20.0.0/24\n    vlan: 20\n";
    let source = lan_served_project(served, &["gw", "files"])
        .replace("machines:\n", &format!("{voice}machines:\n"));
    let router = GW.replace(
        "  - network: lan\n    role: provider\n",
        "  - network: lan\n    role: provider\n  - network: voice\n    role: provider\n",
    );
    atomos_config::recommended::by_name(&source, &[("gw", &router), ("files", PLAIN)])
}

/// Verifies: REQ-VAULT-365, REQ-RESOURCE-65. Technique: partition -- `lan`
/// without its time on a router that serves the clock on no other network,
/// and on one that serves it on `voice`. Oracle: specification (decision
/// 0392 point 2, as amended 2027-01-01: the resolver's front over TLS is
/// the issuing intermediate's second user, only on a machine that carries
/// it for its clock; the owner's 20:19, each service left out on its own)
/// -- the first refused at `lan`'s `without` in the project's file, naming
/// the router's line and both ways out; the second valid, `lan` served its
/// addresses and names alone, and the router carrying its intermediate.
#[test]
fn dns_over_tls_is_served_only_where_the_clock_is_served_too() {
    let refused = one_contradiction(lan_served_machines(
        &format!("{RUN}    without: [ntp]\n"),
        PLAIN,
    ));
    assert_eq!(
        refused.problem,
        "\"lan\" is served DNS over TLS, and this machine carries no issuing intermediate to \
         issue its certificate from: it serves the time of no network"
    );
    assert_eq!(
        (refused.path.as_str(), refused.primary.field.as_str()),
        ("atomos.project.yaml", "networks.without")
    );
    assert_eq!(
        refused
            .related
            .iter()
            .map(|anchor| (anchor.file.as_deref(), anchor.field.as_str()))
            .collect::<Vec<_>>(),
        [(Some("gw.atomos.yaml"), "networks.role")]
    );
    for way_out in [
        "taking `ntp` out of its `without`",
        "decision 0392 point 2",
        "`without: [dns, ntp]`",
    ] {
        assert!(refused.remedy.contains(way_out), "{}", refused.remedy);
    }
    // The clock served on `voice`: the intermediate is carried for it, and
    // the front on `lan` issued from it.
    let machines = with_voice_served(&format!("{RUN}    without: [ntp]\n"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        served_on_lan(&machines),
        BTreeSet::from([Served::Dhcp, Served::Dns])
    );
    let gw = the_machine_called(&machines, "gw");
    assert!(atomos_config::schema::vault::carries_issuing(gw));
    assert!(atomos_config::schema::dns::served_names(gw).is_some());
}

/// Verifies: REQ-RESOURCE-65. Technique: partition -- `without` on a
/// network nobody of the project provides. Oracle: specification (§11b: a
/// field only the provider acts on is refused where nobody provides).
#[test]
fn what_is_left_out_is_said_only_where_the_project_serves() {
    let source = lan_served_project("    without: [ntp]\n", &["gw", "files"])
        .replace("    vlan: 10\n", "    vlan: 10\n    internet: none\n");
    let refused = super::refused(atomos_config::recommended::by_name(
        &source,
        &[("gw", PLAIN), ("files", PLAIN)],
    ));
    assert_eq!(refused.field, "networks.without");
    assert!(
        refused
            .problem
            .contains("only the network's provider acts on"),
        "{}",
        refused.problem
    );
}

/// The ids of the claims `config` makes.
fn claim_ids(config: &Config) -> BTreeSet<String> {
    atomos_config::expectations::derive(config)
        .into_iter()
        .map(|claim| String::from(claim.id))
        .collect()
}

/// Verifies: REQ-RESOURCE-65. Technique: decision-table -- the router's
/// part left out, and a service of the person's on the router answering
/// its port on `lan` or not. Oracle: specification (a part left out is the
/// person's own business, the owner 20:19; the firewall claims what is
/// served) -- the left-out port is claimed closed where nothing of the
/// person's answers there, and not where something does.
#[test]
fn a_port_atomos_leaves_closed_is_the_person_s_where_their_service_answers() {
    let on_the_router = |without: &str, spoken: &str| {
        format!(
            "{}services:\n  - name: own\n    command: [/usr/sbin/own]\n    speaks: \
             [{spoken}]\n    reachable_from: [lan]\n",
            gateway_text(without)
        )
    };
    for (run, without, spoken, claimed_there, not_there) in [
        (
            RUN,
            "    without: [dns, ntp]\n",
            "dns",
            "services:ntp_closed/lan",
            "services:resolver_closed/lan",
        ),
        (
            RUN,
            "    without: [dns, ntp]\n",
            "smb",
            "services:resolver_closed/lan",
            "services:dhcp_closed/lan",
        ),
        (
            "",
            "",
            "dhcp",
            "services:resolver/lan",
            "services:dhcp_closed/lan",
        ),
        (
            "",
            "",
            "smb",
            "services:dhcp_closed/lan",
            "services:dhcp/lan",
        ),
    ] {
        let machines = atomos_config::recommended::by_name(
            &lan_served_project(&format!("{run}{without}"), &["gw", "files"]),
            &[("gw", &on_the_router(without, spoken)), ("files", PLAIN)],
        )
        .unwrap_or_else(|error| panic!("{spoken}: {}", atomos_error::said(&error)));
        let claimed = claim_ids(the_machine_called(&machines, "gw"));
        assert!(
            claimed.contains(claimed_there) && !claimed.contains(not_there),
            "{spoken}: {claimed_there}, not {not_there}: {claimed:?}"
        );
    }
}

/// Verifies: REQ-RESOURCE-67. Technique: metamorphic -- a router that
/// provides `iot` without its DNS and time and `lan` with both, and a file
/// server on both, the router's networks written in either order. Oracle:
/// invariant (what a machine is told follows what is served, not the order
/// of the lines) -- the file server is told the router's resolver, on
/// `lan`, and the same clock, either way.
#[test]
fn a_machine_on_two_networks_is_told_the_resolver_of_the_one_that_serves_it() {
    let iot = "  - name: iot\n    range: 192.168.30.0/24\n    vlan: 30\n    without: [dns, \
               ntp]\n";
    let source = lan_served_project(RUN, &["gw", "files"])
        .replace("machines:\n", &format!("{iot}machines:\n"));
    let files = "networks:\n  - network: iot\n    role: consumer\n  - network: lan\n    role: \
                 consumer\n";
    let mut orders = Vec::new();
    for (first, second) in [("iot", "lan"), ("lan", "iot")] {
        let router = GW.replace(
            "  - network: lan\n    role: provider\n",
            &format!(
                "  - network: {first}\n    role: provider\n  - network: {second}\n    role: \
                 provider\n"
            ),
        );
        let machines =
            atomos_config::recommended::by_name(&source, &[("gw", &router), ("files", files)])
                .unwrap_or_else(|error| panic!("{first}: {}", atomos_error::said(&error)));
        let told: Vec<(String, Option<String>, Option<String>)> =
            the_machine_called(&machines, "files")
                .networks
                .iter()
                .filter_map(|network| {
                    let by = network.named_by.as_ref()?;
                    Some((
                        network.name.value.clone(),
                        by.resolver.clone(),
                        by.clock.clone(),
                    ))
                })
                .collect();
        assert_eq!(told.len(), 1, "{first}: {told:?}");
        assert_eq!(
            (told[0].0.as_str(), told[0].1.as_deref()),
            ("lan", Some("192.168.10.1")),
            "{first}"
        );
        orders.push(told);
    }
    assert_eq!(orders[0], orders[1]);
}

/// Verifies: REQ-RESOURCE-65. Technique: partition -- an allowance for a
/// network whose DNS is left out. Oracle: specification (an allowance lets
/// a name through a resolver of the project's; S-REF-3) -- refused at the
/// network's name, saying `without` is why, not that nobody provides it.
#[test]
fn an_allowance_for_a_network_whose_dns_is_left_out_is_refused_saying_so() {
    let source = lan_served_project(&format!("{RUN}    without: [dns, ntp]\n"), &["gw", "files"])
        .replace(
            "machines:\n",
            "allowances:\n  - name: a.example.net\n    because: one\n    networks: \
             [lan]\nmachines:\n",
        );
    let refused = super::refused(atomos_config::recommended::by_name(
        &source,
        &[("gw", &gateway_text("ntp")), ("files", PLAIN)],
    ));
    assert_eq!(refused.field, "allowances.networks");
    assert!(
        refused
            .problem
            .starts_with("a network whose DNS is left out"),
        "{}",
        refused.problem
    );
}

/// Verifies: REQ-RESOURCE-65. Technique: scenario -- `lan` without its
/// DNS and NTP, the router with its own `dns` block. Oracle: specification
/// (Q-053 as M3.172 reads it; the firewall's openings follow what is
/// served) -- the router opens neither the resolver nor the clock on
/// `lan`, still hands out addresses there, asks its own resolver only for
/// its `dns` block's sake and says so, and its clients on `lan` are told no
/// resolver or clock of it.
#[test]
fn what_is_left_out_is_neither_opened_nor_told() {
    let machines = lan_served_machines(&format!("{RUN}    without: [dns, ntp]\n"), PLAIN)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let gw = the_machine_called(&machines, "gw");
    let on_lan: BTreeSet<u16> = atomos_config::openings::openings(gw)
        .iter()
        .filter(|opening| opening.network() == "lan")
        .map(atomos_config::openings::Opening::port)
        .collect();
    assert!(on_lan.contains(&67), "{on_lan:?}");
    for port in [53, 123, atomos_config::schema::time::NTS_KE] {
        assert!(!on_lan.contains(&port), "{port}: {on_lan:?}");
    }
    assert!(matches!(
        gw.resolution(),
        Resolution::Local(Forwarding::Upstream(_))
    ));
    assert!(!gw.resolves_for_a_network());
    assert!(!atomos_config::schema::time::serves(gw));
    let files = the_machine_called(&machines, "files");
    let by = files.networks[0].named_by.as_ref().expect("named by gw");
    assert_eq!((by.resolver.as_deref(), by.clock.as_deref()), (None, None));
    assert_eq!(by.address, "192.168.10.1");
    assert_eq!(
        files.networks[0].told(),
        atomos_config::schema::dns::Told::Nothing
    );
    let decided = atomos_config::decisions::derive(gw);
    let resolver = decided
        .iter()
        .find(|decision| decision.about == "resolver")
        .expect("a resolver decided");
    assert!(
        resolver.because.contains("`dns` block"),
        "{}",
        resolver.because
    );
}

/// Verifies: REQ-RESOURCE-65. Technique: scenario -- a router that serves
/// no network's DNS and has no `dns` block. Oracle: specification (Q-053's
/// rows, decision record of M3.172) -- it asks what its networks hand it,
/// and says why: `without` leaves the DNS out.
#[test]
fn a_router_that_serves_no_names_asks_what_its_networks_hand_it() {
    let router = gateway_text("ntp").replace("dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n", "");
    let machines = atomos_config::recommended::by_name(
        &lan_served_project(&format!("{RUN}    without: [dns, ntp]\n"), &["gw", "files"]),
        &[("gw", &router), ("files", PLAIN)],
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let gw = the_machine_called(&machines, "gw");
    assert!(matches!(gw.resolution(), Resolution::Assigned));
    let decided = atomos_config::decisions::derive(gw);
    let resolver = decided
        .iter()
        .find(|decision| decision.about == "resolver")
        .expect("a resolver decided");
    assert_eq!(
        resolver.because,
        "it serves no names on lan: `without` leaves the DNS out"
    );
}

/// Verifies: REQ-RESOURCE-67. Technique: partition -- a machine of the
/// project on `lan` whose service speaks DNS there, and one whose service
/// speaks another protocol. Oracle: specification (R18-15: DHCP without
/// atomos's DNS hands out the resolver the project declares) -- the router
/// is told of the first as a resolver of the project's, of the second not.
#[test]
fn a_neighbour_whose_service_speaks_dns_is_told_as_a_resolver() {
    for (spoken, resolves) in [("dns", true), ("smb", false)] {
        let machines =
            lan_served_machines(&format!("{RUN}    without: [dns, ntp]\n"), &serving(spoken))
                .unwrap_or_else(|error| panic!("{spoken}: {}", atomos_error::said(&error)));
        let lan = the_machine_called(&machines, "gw")
            .networks
            .iter()
            .find(|network| network.name.value == "lan")
            .expect("on lan");
        let told: Vec<(&str, bool)> = lan
            .neighbours
            .iter()
            .map(|neighbour| (neighbour.name.as_str(), neighbour.resolves))
            .collect();
        assert_eq!(told, [("files", resolves)], "{spoken}");
    }
}

/// Verifies: REQ-RESOURCE-35, REQ-RESOURCE-66. Technique: scenario -- a file server whose
/// own service answers DHCP on `lan`, where the router hands addresses out
/// (decision 0276's worked case: the stray DHCP server, now a service of
/// the person's). Oracle: specification (CD-F6 (a); CD-F1 (a): what can
/// never work together is an error) -- refused, naming both claims where
/// each is written, and both ways out.
#[test]
fn two_dhcp_servers_on_one_network_are_refused_naming_both() {
    let refused = one_contradiction(lan_served_machines(RUN, &serving("dhcp")));
    assert_eq!(
        refused.problem,
        "the service \"own\" on files and gw both serve control:dhcpv4@lan"
    );
    assert_eq!(refused.path, "files.atomos.yaml");
    assert_eq!(refused.primary.field, "services.speaks");
    assert_eq!(refused.related.len(), 1);
    assert_eq!(
        (
            refused.related[0].file.as_deref(),
            refused.related[0].field.as_str()
        ),
        (Some("atomos.project.yaml"), "networks.dhcp")
    );
    for way_out in ["leave out \"lan\"'s `dhcp`", "out of its `reachable_from`"] {
        assert!(refused.remedy.contains(way_out), "{}", refused.remedy);
    }
    // The router's own DHCP and a service of the person's on the router:
    // one machine's two answers on one port, refused by the machine's own
    // judgement before the project's, naming the service.
    let router = format!("{GW}{}", &serving("dhcp")[PLAIN.len()..]);
    let refused = one_contradiction(atomos_config::recommended::by_name(
        &lan_served_project(RUN, &["gw", "files"]),
        &[("gw", &router), ("files", PLAIN)],
    ));
    assert_eq!(
        refused.problem,
        "the service own and the addresses this machine hands out both claim \
         listen:inet:host:udp/67:[::], and only one of the two can hold it: the order they \
         start in would pick which -- why: the service own (services.name, line 11) claims \
         listen:inet:host:udp/67:[::], and the addresses this machine hands out \
         (networks.role, line 3) claims listen:inet:host:udp/67:[::]"
    );
}

/// The project of a router pair, `gw`, that provides `lan` and `voice`,
/// handing addresses out on both, and a file server on `lan`.
const PAIRED_OFFICE: &str = "name: office\ndomain: office.example.com\nsites:\n  - name: \
                             berlin\n    timezone: Europe/Berlin\nnetworks:\n  - name: \
                             uplink\n    internet: exposed\n  - name: lan\n    range: \
                             192.168.10.0/24\n    vlan: 10\n    dhcp: \
                             192.168.10.100-192.168.10.200\n  - name: voice\n    range: \
                             10.20.0.0/24\n    vlan: 20\n    dhcp: \
                             10.20.0.100-10.20.0.200\nmachines:\n  - name: gw\n    \
                             instances: pair\n  - name: files\n    instances: one\n";

/// A member of the pair of [`PAIRED_OFFICE`].
const MEMBER: &str = "networks:\n  - network: lan\n    role: provider\n  - network: voice\n    \
                      role: provider\n    address: 10.20.0.254\n  - network: uplink\n    role: \
                      consumer\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: \
                      passphrase\n";

/// Verifies: REQ-RESOURCE-66, REQ-RESOURCE-35. Technique: metamorphic --
/// a router pair whose members each run a DHCP server of the person's on
/// `lan`, where atomos's runs are left out, the second member's server first
/// or second in its list; and the pair's own DHCP alone. Oracle:
/// specification (atomos's part of a pair is the pair's, one provider; a
/// service runs on its member alone; one order-independent judgement,
/// decision 0276 point 6) -- the two members' servers refused either way,
/// naming both; the pair's own DHCP one holder, valid.
#[test]
fn a_pair_holds_atomos_s_part_as_one_and_its_members_servers_apart() {
    let server = "  - name: own\n    command: [/usr/sbin/own]\n    speaks: [dhcp]\n    \
                  reachable_from: [lan]\n";
    let spare = "  - name: spare\n    command: [/usr/sbin/spare]\n    speaks: [smb]\n    \
                 reachable_from: [lan]\n";
    // No run anywhere: Kea answers on a machine's every network at once.
    let without_run =
        PAIRED_OFFICE
            .replacen(RUN, "", 1)
            .replacen("    dhcp: 10.20.0.100-10.20.0.200\n", "", 1);
    for second in [server.to_owned(), format!("{spare}{server}")] {
        let refused = one_contradiction(atomos_config::recommended::by_name(
            &without_run,
            &[
                ("gw-a", &format!("{MEMBER}services:\n{server}")),
                ("gw-b", &format!("{MEMBER}services:\n{second}")),
                ("files", PLAIN),
            ],
        ));
        assert_eq!(
            refused.problem,
            "the service \"own\" on gw-a and the service \"own\" on gw-b both serve \
             control:dhcpv4@lan",
            "{second}"
        );
    }
    atomos_config::recommended::by_name(
        PAIRED_OFFICE,
        &[("gw-a", MEMBER), ("gw-b", MEMBER), ("files", PLAIN)],
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// Verifies: REQ-RESOURCE-35, REQ-RESOURCE-66. Technique: state transition -- the router's
/// DHCP left out, its run taken away. Oracle: specification (CD-F1 (a): a
/// stand-down of atomos's part resolves it; a part left out is the
/// person's own business, 20:19) -- the project validates, the router
/// hands out no address and opens no DHCP there, and its other services on
/// `lan` stay.
#[test]
fn with_the_router_s_dhcp_left_out_the_person_s_server_stands() {
    let machines = lan_served_machines("", &serving("dhcp"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        served_on_lan(&machines),
        BTreeSet::from([Served::Dns, Served::Ntp])
    );
    let gw = the_machine_called(&machines, "gw");
    assert!(
        atomos_config::openings::openings(gw)
            .iter()
            .all(|opening| opening.port() != 67),
        "no DHCP of atomos's on the router"
    );
    // The file server keeps its derived address: the project's machines do
    // not depend on the DHCP left out.
    let files = &the_machine_called(&machines, "files").networks[0];
    assert_eq!(
        files.own_address().as_deref(),
        files
            .address
            .value
            .fixed()
            .map(|fixed| fixed.host().to_string())
            .as_deref()
    );
    assert!(files.own_address().is_some());
}

/// Verifies: REQ-RESOURCE-35, REQ-RESOURCE-66. Technique: partition -- two services of the
/// person's on two machines, each speaking `DHCPv6` on a network nobody of
/// the project provides; and DNS, which a client asks only where it is told.
/// Oracle: specification (CD-F6 (a): judged over every machine; RFC 8415
/// section 18.2.1 and RFC 1035) -- the two `DHCPv6` servers are refused,
/// naming both; two DNS servers are not.
#[test]
fn two_servers_a_client_finds_by_multicast_are_refused_and_two_it_is_told_of_are_not() {
    let source = |order: &[&str]| {
        lan_served_project(RUN, order).replace(
            "  - name: lan\n",
            "  - name: bench\n    internet: none\n  - name: lan\n",
        )
    };
    let on_lab = |spoken: &str| {
        format!(
            "networks:\n  - network: lan\n    role: consumer\n  - network: bench\n    role: \
             consumer\n    address: dhcp\nservices:\n  - name: own\n    command: \
             [/usr/sbin/own]\n    speaks: [{spoken}]\n    reachable_from: [bench]\n"
        )
    };
    let refused = one_contradiction(atomos_config::recommended::by_name(
        &source(&["gw", "files", "lab"]),
        &[
            ("gw", GW),
            ("files", &on_lab("dhcpv6")),
            ("lab", &on_lab("dhcpv6")),
        ],
    ));
    assert_eq!(
        refused.problem,
        "the service \"own\" on files and the service \"own\" on lab both serve \
         control:dhcpv6@bench"
    );
    assert_eq!(refused.related[0].file, Some("lab.atomos.yaml".to_owned()));
    atomos_config::recommended::by_name(
        &source(&["gw", "files", "lab"]),
        &[
            ("gw", GW),
            ("files", &on_lab("dns")),
            ("lab", &on_lab("dns")),
        ],
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// Verifies: REQ-RESOURCE-35, REQ-RESOURCE-66. Technique: metamorphic -- the project's
/// machines listed in every order. Oracle: invariant (the judgement is one
/// order-independent function, decision 0276 point 6) -- the same refusal,
/// word for word, whatever the order.
#[test]
fn the_order_of_the_project_s_machines_changes_no_verdict() {
    let said: BTreeSet<String> = [["gw", "files"], ["files", "gw"]]
        .iter()
        .map(|order| {
            let refused = atomos_config::recommended::by_name(
                &lan_served_project(RUN, order),
                &[("gw", GW), ("files", &serving("dhcp"))],
            );
            atomos_error::said(&refused.expect_err("refused"))
        })
        .collect();
    assert_eq!(said.len(), 1, "{said:?}");
}

/// Verifies: REQ-RESOURCE-35, REQ-RESOURCE-66. Technique: scenario -- the router reflects
/// multicast DNS on `lan`, where a machine of the project opens a service
/// to its clients. Oracle: specification (one holder of each control is
/// no conflict) -- the project validates.
#[test]
fn one_machine_reflecting_on_a_network_holds_its_control_alone() {
    let machines = lan_served_machines(RUN, &serving("smb"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        !atomos_config::reflection::networks(the_machine_called(&machines, "gw")).is_empty(),
        "the router reflects on lan"
    );
}
