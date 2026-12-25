// SPDX-License-Identifier: Apache-2.0

//! The surface a configuration declares for people's own software and how
//! much of it the project's tests reach (decision 0277 §9, roadmap M3.154):
//! the surface as a function of the configuration, the static map of what
//! asks each item, the tests that repeat a derived claim, the proposals and
//! the record of a run.
//!
//! Each test names its technique and its oracle: the surface and the
//! proposals by properties of the configuration (each declared port by each
//! reaching network once; a proposal filled in reads as a test, unfilled it
//! is refused); the static map by equivalence partitions over the item
//! kinds, whose oracle is the documented meaning of each test kind
//! (`docs/schema/README.md`, "Where your own assertions fit"); the record by
//! its documented form (`coverage::record`).

mod common;

use atomos_config::coverage::record::{self, Connection, Record};
use atomos_config::coverage::{Coverage, Item, Repeated, Unproposed, covered, surface};
use atomos_config::expectations::derive;
use atomos_config::schema::Config;
use atomos_config::schema::firewall::{Port, Protocol};
use atomos_config::schema::operator_tests::open_part;
use atomos_config::warnings;
use proptest::prelude::*;

use common::projects::on;
use common::refusals::expect_invalid_on;

/// The project's two networks the machine is on: home, behind somebody
/// else's router, and the lab beside it.
const NETWORKS: &str = "networks:\n  - name: home\n    internet: outbound\n    range: \
                        192.168.1.0/24\n  - name: lab\n    range: 192.168.30.0/24\n    internet: \
                        none\n";

/// The machine on both.
const ON_BOTH: &str = "networks:\n  - network: home\n  - network: lab\n    address: 192.168.30.5\n";

/// The release page: a port reached from home, a path it reads.
const RELEASES: &str = "services:\n  - name: releases\n    package: nginx\n    command: \
                        [/usr/sbin/nginx, -g, \"daemon off;\"]\n    speaks: [tcp/80]\n    \
                        reachable_from: [home]\n    reads: [/srv/work/releases]\n";

/// The pool whose dataset holds what the release page reads.
const POOL: &str = "pools:\n  - name: tank\n    disks: 1\n    mirrored: false\n    datasets:\n      \
                    - name: work\n        path: /srv/work\n";

/// The machine on both networks with `rest` after them, accepted.
fn accepted(rest: &str) -> Config {
    on(NETWORKS, &format!("{ON_BOTH}{rest}"))
        .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)))
}

/// What asks the surface of the machine with `rest`, of every claim it
/// carries.
fn coverage_of(rest: &str) -> Coverage {
    let config = accepted(rest);
    covered(&config, &derive(&config))
}

/// The item of `coverage` that is `item`'s.
fn item<'a>(coverage: &'a Coverage, item: &Item) -> &'a atomos_config::coverage::Covered {
    coverage
        .items
        .iter()
        .find(|covered| covered.item == *item)
        .unwrap_or_else(|| panic!("no {item} among {:?}", coverage.items))
}

/// The release page's port from home.
fn releases_from_home() -> Item {
    Item::Port {
        service: "releases".to_owned(),
        network: "home".to_owned(),
        port: Port::tcp(80),
    }
}

/// `tests:` holding one test, its lines `lines` after its name.
fn with_a_test(name: &str, lines: &str) -> String {
    format!("tests:\n  - name: {name}\n{lines}")
}

#[test]
fn a_machine_without_a_service_has_an_empty_surface() {
    // Boundary: no service, whatever else the machine declares -- a pool,
    // tests of its own.
    let config = accepted(&format!(
        "{POOL}{}",
        with_a_test("a-file", "    file: /srv/work/x\n")
    ));
    assert_eq!(surface(&config), []);
    assert_eq!(covered(&config, &derive(&config)).reached(), (0, 0));
}

#[test]
fn a_service_s_surface_is_its_ports_by_network_its_unit_its_reads_and_their_datasets() {
    // The oracle is the block's documented meaning (`schema/services.rs`):
    // each port by each network `reachable_from` names, the unit
    // `<name>.service`, each path `reads` names, and the dataset that holds
    // it -- each at the line that declares it.
    let config = accepted(&format!("{RELEASES}{POOL}"));
    let declared = surface(&config);
    let items: Vec<&Item> = declared.iter().map(|declared| &declared.item).collect();
    assert_eq!(
        items,
        [
            &releases_from_home(),
            &Item::Unit {
                service: "releases".to_owned(),
                unit: "releases.service".to_owned()
            },
            &Item::Path {
                service: "releases".to_owned(),
                path: "/srv/work/releases".to_owned()
            },
            &Item::Dataset {
                service: "releases".to_owned(),
                pool: "tank".to_owned(),
                dataset: "work".to_owned(),
                path: "/srv/work".to_owned()
            },
        ]
    );
    let fields: Vec<&str> = declared
        .iter()
        .map(|declared| declared.origin.field.as_str())
        .collect();
    assert_eq!(
        fields,
        [
            "services.reachable_from",
            "services.name",
            "services.reads",
            "pools.datasets.path"
        ]
    );
    assert_eq!(
        declared
            .iter()
            .map(|declared| declared.item.to_string())
            .collect::<Vec<_>>(),
        [
            "tcp/80 from home",
            "the unit releases.service",
            "the path /srv/work/releases",
            "the dataset tank/work at /srv/work"
        ]
    );
}

#[test]
fn a_dataset_is_on_the_surface_where_it_holds_a_read_path_deepest_or_lies_below_one() {
    // Equivalence partitions of a dataset's mount against the path the
    // service reads: the deepest that holds it, one that holds it above
    // that, one below it, and one beside it. The oracle is how the kernel
    // resolves a path to a mount: the deepest mount at or above it -- and
    // for the proposal, the entry `tests.file` reads.
    let pool = "pools:\n  - name: tank\n    disks: 1\n    mirrored: false\n    datasets:\n      \
                - name: all\n        path: /srv\n      - name: work\n        path: /srv/work\n      \
                - name: archive\n        path: /srv/work/releases/archive\n      - name: other\n        \
                path: /srv/other\n";
    let config = accepted(&format!("{RELEASES}{pool}"));
    let datasets: Vec<String> = surface(&config)
        .into_iter()
        .filter(|declared| matches!(declared.item, Item::Dataset { .. }))
        .map(|declared| declared.item.to_string())
        .collect();
    assert_eq!(
        datasets,
        [
            "the dataset tank/work at /srv/work",
            "the dataset tank/archive at /srv/work/releases/archive"
        ]
    );
    // The one below the path is asked by a file of its own, which its
    // author names: the test proposed writes its mount and leaves the file.
    let coverage = covered(&config, &derive(&config));
    let below = coverage
        .items
        .iter()
        .find(|covered| {
            covered.item.to_string() == "the dataset tank/archive at /srv/work/releases/archive"
        })
        .expect("on the surface");
    assert_eq!(
        below
            .proposal
            .as_ref()
            .map(|proposal| proposal.entry.as_str()),
        Some(
            "  # <file>: a file of releases's on the dataset tank/archive\n  - name: \
             releases-keeps\n    file: /srv/work/releases/archive/<file>\n"
        )
    );
}

/// A service named `name`, answering on `ports`, each reached from every
/// network of `from`.
fn service(name: &str, ports: &[Port], from: &[&str]) -> String {
    let ports: Vec<String> = ports.iter().map(|port| port.written()).collect();
    format!(
        "  - name: {name}\n    command: [/usr/bin/socat, TCP-LISTEN:1]\n    speaks: [{}]\n    \
         reachable_from: [{}]\n",
        ports.join(", "),
        from.join(", ")
    )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn every_declared_port_by_every_reaching_network_is_on_the_surface_exactly_once(
        services in proptest::collection::vec(
            (
                proptest::collection::btree_set((20_000u16..30_000, any::<bool>()), 1..4),
                proptest::sample::subsequence(vec!["home", "lab"], 1..=2),
            ),
            0..4,
        )
    ) {
        // A property of the derivation, the oracle the cartesian product of
        // what is written: every service's every port by every network its
        // `reachable_from` names, once -- and nothing else a port. Ports are
        // made distinct across services, which the coherence check holds a
        // file to.
        let mut used = std::collections::BTreeSet::new();
        let mut written = String::from("services:\n");
        let mut wanted = Vec::new();
        for (index, (ports, from)) in services.iter().enumerate() {
            let name = format!("service{index}");
            let ports: Vec<Port> = ports
                .iter()
                .filter(|(number, _)| used.insert(*number))
                .map(|(number, udp)| if *udp { Port::udp(*number) } else { Port::tcp(*number) })
                .collect();
            if ports.is_empty() {
                continue;
            }
            written.push_str(&service(&name, &ports, from));
            for port in &ports {
                for network in from {
                    wanted.push(Item::Port {
                        service: name.clone(),
                        network: (*network).to_owned(),
                        port: *port,
                    });
                }
            }
        }
        let rest = if wanted.is_empty() { String::new() } else { written };
        let config = accepted(&rest);
        let mut ports: Vec<Item> = surface(&config)
            .into_iter()
            .map(|declared| declared.item)
            .filter(|item| matches!(item, Item::Port { .. }))
            .collect();
        ports.sort();
        wanted.sort();
        prop_assert_eq!(ports, wanted);
    }
}

#[test]
fn a_port_is_asked_from_its_network_by_each_kind_that_asks_a_port_and_by_no_other() {
    // Equivalence partitions of the kinds asked from outside: each that
    // asks the port from its network names it; the same from another
    // network, another port, and a kind that asks no port do not. The
    // derived claims that ask it are `services:reachable` and the scan of
    // the ports that answer from home, which asks every TCP port.
    let naming = |lines: &str| -> Vec<String> {
        let coverage = coverage_of(&format!("{RELEASES}{}", with_a_test("asked", lines)));
        item(&coverage, &releases_from_home()).tests.clone()
    };
    let asked = vec!["tests:asked".to_owned()];
    for lines in [
        "    latency: tcp/80\n    within: 500ms\n    from: home\n",
        "    encrypted: tcp/80\n    from: home\n",
        "    http: http://gw.example/latest\n    from: home\n",
        "    http: http://gw.example:80/latest\n    from: home\n",
        "    tls: gw.example:80\n    from: home\n",
        "    audit: gw.example:80\n    from: home\n",
    ] {
        assert_eq!(naming(lines), asked, "{lines}");
    }
    for lines in [
        "    latency: tcp/80\n    within: 500ms\n    from: lab\n",
        "    http: http://gw.example:8080/latest\n    from: home\n",
        "    http: https://gw.example/\n    from: home\n",
        "    route: lab\n    from: home\n",
        "    audit: ssh\n    from: home\n",
        "    file: /srv/work/releases/index.html\n",
    ] {
        assert_eq!(naming(lines), Vec::<String>::new(), "{lines}");
    }
    let coverage = coverage_of(RELEASES);
    assert_eq!(
        item(&coverage, &releases_from_home()).claims,
        [
            "firewall:answers/home",
            "services:reachable/releases/home/tcp/80"
        ]
    );
    // `reachable` asks a port from its network as well; asking exactly the
    // ports that answer from home, it asks what the scan asks, and so
    // counts as the scan, not as the project's own test.
    let repeating = coverage_of(&format!(
        "{RELEASES}{}",
        with_a_test("asked", "    reachable: [tcp/80]\n    from: home\n")
    ));
    assert_eq!(
        repeating.repeated,
        [Repeated {
            test: "tests:asked".to_owned(),
            claim: "firewall:answers/home".to_owned()
        }]
    );
    assert_eq!(
        item(&repeating, &releases_from_home()).tests,
        Vec::<String>::new()
    );
}

#[test]
fn a_udp_port_is_asked_by_a_resolver_s_test_or_a_clock_s_from_its_network() {
    // Equivalence partitions of the kinds that ask a UDP port's answer
    // from a network: a name asked, on udp/53, and the time, on udp/123;
    // the same from another network asks neither. The oracle is the
    // kinds' documented meaning (`docs/schema/README.md`).
    let served = RELEASES.replace("speaks: [tcp/80]", "speaks: [udp/53, udp/123]");
    let naming = |lines: &str, number: u16| -> Vec<String> {
        let coverage = coverage_of(&format!("{served}{}", with_a_test("asked", lines)));
        let port = Item::Port {
            service: "releases".to_owned(),
            network: "home".to_owned(),
            port: Port::udp(number),
        };
        item(&coverage, &port).tests.clone()
    };
    let asked = vec!["tests:asked".to_owned()];
    assert_eq!(
        naming("    resolves: www.example.org\n    from: home\n", 53),
        asked
    );
    assert_eq!(naming("    ntp: home\n    from: home\n", 123), asked);
    assert_eq!(
        naming(
            "    resolves: www.example.org\n    from: lab\n    network: home\n",
            53
        ),
        Vec::<String>::new()
    );
}

#[test]
fn a_unit_is_named_by_a_word_that_is_it_and_a_path_also_below_it() {
    // Equivalence partitions of the words a check says: the unit's name
    // alone, inside a command's words; a path at or below the declared one
    // -- by a file kind or a command's word -- and a sibling path that only
    // begins alike.
    let unit = Item::Unit {
        service: "releases".to_owned(),
        unit: "releases.service".to_owned(),
    };
    let path = Item::Path {
        service: "releases".to_owned(),
        path: "/srv/work/releases".to_owned(),
    };
    let dataset = Item::Dataset {
        service: "releases".to_owned(),
        pool: "tank".to_owned(),
        dataset: "work".to_owned(),
        path: "/srv/work".to_owned(),
    };
    let tests = |lines: &str, of: &Item| -> Vec<String> {
        let coverage = coverage_of(&format!("{RELEASES}{POOL}{}", with_a_test("asked", lines)));
        item(&coverage, of).tests.clone()
    };
    let asked = vec!["tests:asked".to_owned()];
    assert_eq!(
        tests(
            "    command: [/usr/bin/systemctl, reload, releases.service]\n",
            &unit
        ),
        asked
    );
    assert_eq!(
        tests(
            "    command: [/usr/bin/systemctl, reload, releases.service2]\n",
            &unit
        ),
        Vec::<String>::new()
    );
    assert_eq!(
        tests("    file: /srv/work/releases/index.html\n", &path),
        asked
    );
    assert_eq!(
        tests("    file: /srv/work/releases-old/index.html\n", &path),
        Vec::<String>::new()
    );
    assert_eq!(tests("    directory: /srv/work/other\n", &dataset), asked);
    assert_eq!(
        tests(
            "    command: [/usr/bin/test, -s, /srv/work/releases]\n",
            &path
        ),
        asked
    );
    // The derived claims of each, by their ids.
    let coverage = coverage_of(&format!("{RELEASES}{POOL}"));
    let claims = |of: &Item| item(&coverage, of).claims.clone();
    assert!(claims(&unit).contains(&"services:running/releases".to_owned()));
    assert!(claims(&unit).contains(&"services:confined/releases".to_owned()));
    assert!(claims(&path).contains(&"services:reads/releases/srv/work/releases".to_owned()));
}

#[test]
fn a_test_that_asks_what_a_derived_claim_asks_repeats_it_and_is_said_as_information() {
    // The oracle is the definition: the same check, asked the same way. A
    // unit test asks what `services:running` asks, a port test from home
    // what `services:reachable` asks; a test turned round, or from another
    // network, asks something else.
    let rest = format!(
        "{RELEASES}tests:\n  - name: releases-runs\n    unit: releases.service\n  - name: \
         releases-reached\n    port: tcp/80\n    from: home\n  - name: releases-closed-to-lab\n    \
         port: tcp/80\n    from: lab\n    holds: false\n  - name: releases-stopped\n    unit: \
         releases.service\n    holds: false\n"
    );
    let coverage = coverage_of(&rest);
    assert_eq!(
        coverage.repeated,
        [
            Repeated {
                test: "tests:releases-runs".to_owned(),
                claim: "services:running/releases".to_owned()
            },
            Repeated {
                test: "tests:releases-reached".to_owned(),
                claim: "services:reachable/releases/home/tcp/80".to_owned()
            },
            Repeated {
                test: "tests:releases-closed-to-lab".to_owned(),
                claim: "services:unreachable/releases/lab/tcp/80".to_owned()
            },
        ]
    );
    // And reaches nothing: the unit and the port count no test of the
    // project's, though one asks each -- as its claim does already.
    let unit = Item::Unit {
        service: "releases".to_owned(),
        unit: "releases.service".to_owned(),
    };
    assert_eq!(item(&coverage, &unit).tests, ["tests:releases-stopped"]);
    assert_eq!(
        item(&coverage, &releases_from_home()).tests,
        Vec::<String>::new()
    );
    assert_eq!(coverage.tests, ["tests:releases-stopped"]);
    // Said by `validate` and `build` among the configuration's findings, as
    // a note at the test's name: information, which holds nothing.
    let notes: Vec<_> = warnings::of_the_configuration(&accepted(&rest))
        .into_iter()
        .filter(|warning| warning.id() == "test-repeats-a-claim")
        .collect();
    assert_eq!(notes.len(), 3);
    assert!(notes.iter().all(warnings::Warning::is_information));
    assert!(
        notes[0].text.contains("\"releases-runs\"")
            && notes[0].text.contains("services:running/releases"),
        "{}",
        notes[0].text
    );
}

#[test]
fn every_proposal_filled_in_reads_as_a_test_and_unfilled_is_refused_at_its_part() {
    // A round trip over every kind of item proposed for: each proposal's
    // open part filled as its author would, its entry appended to the file,
    // reads and validates -- and reaches its item; left open, the file is
    // refused at the proposal's field, naming the open part. A port over
    // UDP but a resolver's and a unit, which no kind asks yet, and the
    // dataset the path's test reaches carry why instead, which names them.
    let udp = RELEASES.replace("speaks: [tcp/80]", "speaks: [tcp/80, udp/53, udp/5683]");
    let rest = format!("{udp}{POOL}");
    let coverage = coverage_of(&rest);
    assert_eq!(coverage.reached(), (0, 6));
    let mut proposed = 0;
    for covered in &coverage.items {
        let Some(proposal) = &covered.proposal else {
            let why = covered.unproposed.expect("why none is proposed");
            let (expected, named) = match &covered.item {
                Item::Unit { .. } => (Unproposed::Unit, "a unit"),
                Item::Dataset { .. } => (Unproposed::ByItsPath, "the path"),
                _ => (Unproposed::Udp, "UDP port"),
            };
            assert_eq!(why, expected, "{}", covered.item);
            assert!(why.why().contains(named), "{}", why.why());
            continue;
        };
        proposed += 1;
        assert_eq!(open_part(&proposal.entry), Some(proposal.open.as_str()));
        let filled = proposal
            .entry
            .replace("<page>", "latest")
            .replace("<name>", "www.example.org")
            .replace("<file>", "index.html");
        let written = format!("{rest}tests:\n{filled}");
        let reached = coverage_of(&written);
        assert!(
            item(&reached, &covered.item)
                .tests
                .contains(&format!("tests:{}", proposal.name)),
            "{} does not reach {}:\n{filled}",
            proposal.name,
            covered.item
        );
        let refused = expect_invalid_on(
            NETWORKS,
            &format!("{ON_BOTH}{rest}tests:\n{}", proposal.entry),
        );
        assert_eq!(refused.found, proposal.open, "{}", proposal.entry);
        assert_eq!(
            refused.problem,
            "a part of a proposed test still to be written"
        );
    }
    assert_eq!(
        proposed, 3,
        "the port over TCP, the resolver's and the path"
    );
}

#[test]
fn a_page_is_proposed_at_the_machine_s_name_and_its_domain_by_its_port_s_scheme() {
    // Equivalence partitions of a TCP port: HTTP's, HTTPS's and another,
    // which is asked over HTTP at its number; and of the machine: with a
    // domain, whose name is its host name in it, and without. The oracle
    // is RFC 3986's authority, whose port is left out where it is the
    // scheme's (section 6.2.3), and `http:`'s documented form.
    let ports = RELEASES.replace("speaks: [tcp/80]", "speaks: [tcp/80, tcp/443, tcp/8080]");
    let entry = |config: &Config, number: u16| {
        let coverage = covered(config, &derive(config));
        let port = Item::Port {
            service: "releases".to_owned(),
            network: "home".to_owned(),
            port: Port::tcp(number),
        };
        let proposal = item(&coverage, &port).proposal.clone().expect("proposed");
        proposal.entry.lines().nth(2).expect("its kind").to_owned()
    };
    let bare = accepted(&ports);
    assert_eq!(entry(&bare, 80), "    http: http://gw/<page>");
    assert_eq!(entry(&bare, 443), "    http: https://gw/<page>");
    assert_eq!(entry(&bare, 8080), "    http: http://gw:8080/<page>");
    let named = on(
        &format!("{NETWORKS}domain: home.arpa\n"),
        &format!("{ON_BOTH}{ports}"),
    )
    .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)));
    assert_eq!(entry(&named, 80), "    http: http://gw.home.arpa/<page>");
    let page = item(&covered(&named, &derive(&named)), &releases_from_home())
        .proposal
        .clone()
        .expect("proposed");
    assert_eq!(
        page.entry,
        "  # <page>: the page that shows releases answers as it should on tcp/80 from home\n  \
         - name: releases-home-tcp-80\n    http: http://gw.home.arpa/<page>\n    from: home\n"
    );
}

#[test]
fn a_proposal_takes_a_name_no_test_has() {
    // Technique: boundary value -- the name a proposal would take is a
    // test's already. Oracle: the documented rule, a number after it.
    let coverage = coverage_of(&format!(
        "{RELEASES}{}",
        with_a_test("releases-reads", "    file: /etc/hostname\n")
    ));
    let path = Item::Path {
        service: "releases".to_owned(),
        path: "/srv/work/releases".to_owned(),
    };
    assert_eq!(
        item(&coverage, &path)
            .proposal
            .as_ref()
            .map(|proposal| proposal.name.as_str()),
        Some("releases-reads-2")
    );
}

#[test]
fn an_open_part_is_one_a_proposal_writes_and_nothing_else() {
    // Equivalence classes: each part a proposal writes, alone or inside a
    // URL, a name or a path; text that holds other brackets -- markup, an
    // empty pair, capitals -- and none. And a test whose command holds
    // markup, which no proposal writes, validates.
    assert_eq!(open_part("<page>"), Some("<page>"));
    assert_eq!(open_part("http://gw:8080/<page>"), Some("<page>"));
    assert_eq!(open_part("<name>"), Some("<name>"));
    assert_eq!(open_part("/srv/<file>"), Some("<file>"));
    for none in [
        "<>",
        "<Page>",
        "<title>",
        "x < y > z",
        "no brackets",
        "<page",
    ] {
        assert_eq!(open_part(none), None, "{none}");
    }
    let markup = accepted(&with_a_test(
        "titled",
        "    command: [/usr/bin/grep, -q, \"<title>releases</title>\", /srv/work/index.html]\n",
    ));
    assert_eq!(markup.tests[0].name.value, "titled");
}

/// A connection of the machine `gw` on `network` and `port` while `test`
/// was asked.
fn connection(test: &str, network: &str, port: Port) -> Connection {
    Connection {
        machine: "gw".to_owned(),
        test: atomos_config::expectations::operators_test(test),
        network: network.to_owned(),
        port,
    }
}

#[test]
fn a_run_s_connections_reach_their_port_and_take_its_proposal_away() {
    // Technique: equivalence partitioning over a record's connections --
    // this machine's, by its host name, of a test of its that counts, on
    // the port and its network, and the same again, counted once; another
    // network's, port's or machine's; and a test it no longer has. Oracle: the record's documented form,
    // joined to the configuration's map by machine, test, network and port.
    let coverage = coverage_of(&format!(
        "{RELEASES}{}",
        with_a_test("pages", "    file: /etc/hostname\n")
    ));
    let gone = connection("gone", "home", Port::tcp(80));
    let record = Record {
        connections: vec![
            connection("pages", "home", Port::tcp(80)),
            connection("pages", "home", Port::tcp(80)),
            connection("pages", "lab", Port::tcp(80)),
            connection("pages", "home", Port::tcp(81)),
            Connection {
                machine: "other".to_owned(),
                ..connection("pages", "home", Port::tcp(80))
            },
            gone.clone(),
        ],
        services: Vec::new(),
    };
    assert_eq!(coverage.uncounted(&record), [&gone]);
    let seen = coverage.with(&record);
    let port = item(&seen, &releases_from_home());
    assert_eq!(port.connected, ["tests:pages"]);
    assert_eq!(port.proposal, None);
    assert_eq!(seen.reached(), (1, 3));
}

#[test]
fn a_record_is_read_as_it_is_written_put_in_order_each_once() {
    // Technique: a round trip through the writer, and the reader against
    // the documented form, which is the oracle.
    let record = Record {
        connections: vec![
            connection("pages", "lab", Port::udp(5683)),
            connection("pages", "home", Port::tcp(80)),
        ],
        services: Vec::new(),
    };
    let read = record::read(record.json().as_bytes()).expect("read");
    let mut sorted = record.connections.clone();
    sorted.sort();
    assert_eq!(read.connections, sorted);
    let documented = br#"{"connections": [{"machine": "sensor01", "test": "tests:readings-are-current", "network": "plant", "port": "tcp/8080"}, {"machine": "sensor01", "test": "tests:readings-are-current", "network": "plant", "port": "tcp/8080"}], "services": []}"#;
    let read = record::read(documented).expect("read");
    assert_eq!(read.connections.len(), 1);
    assert_eq!(read.connections[0].port, Port::tcp(8080));
    assert_eq!(read.connections[0].port.protocol, Protocol::Tcp);
    // Written as serde writes the record -- one serialisation, the port as
    // the configuration writes it -- and the claim's id as derivation
    // makes an operator's test's.
    assert_eq!(
        read.json(),
        "{\n  \"connections\": [\n    {\n      \"machine\": \"sensor01\",\n      \"test\": \
         \"tests:readings-are-current\",\n      \"network\": \"plant\",\n      \"port\": \
         \"tcp/8080\"\n    }\n  ],\n  \"services\": []\n}\n"
    );
    assert_eq!(
        read.connections[0].test,
        atomos_config::expectations::operators_test("readings-are-current")
    );
    assert_eq!(
        record::read(b"{\"connections\": [], \"services\": []}").expect("read"),
        Record::default()
    );
    // Joined machine by machine, as a command that tests several writes
    // it into the record it began empty.
    let joined = read.joined(vec![connection("x", "home", Port::tcp(1))]);
    assert_eq!(
        joined.connections,
        [
            connection("x", "home", Port::tcp(1)),
            Connection {
                machine: "sensor01".to_owned(),
                test: "tests:readings-are-current".to_owned(),
                network: "plant".to_owned(),
                port: Port::tcp(8080),
            }
        ]
    );
}

#[test]
fn a_record_that_is_not_one_is_refused_naming_what_is_wrong() {
    // Technique: one equivalence partition per refusal -- not JSON, a
    // member unknown or missing, and each value not of its kind. Oracle:
    // the record's documented form, and the member each refusal names.
    let one = |members: &str| format!("{{\"connections\": [{{{members}}}], \"services\": []}}");
    let fine = "\"machine\": \"gw\", \"test\": \"tests:t\", \"network\": \"home\", \"port\": \
                \"tcp/80\"";
    assert!(matches!(
        record::read(b"not json"),
        Err(record::Error::Malformed { .. })
    ));
    assert!(matches!(
        record::read(one(&format!("{fine}, \"version\": 1")).as_bytes()),
        Err(record::Error::Malformed { .. })
    ));
    assert!(matches!(
        record::read(b"{\"connections\": [{\"machine\": \"gw\"}], \"services\": []}"),
        Err(record::Error::Malformed { .. })
    ));
    for (member, bad) in [
        ("machine", "\"machine\": \"Gw\""),
        ("test", "\"test\": \"services:running/x\""),
        ("network", "\"network\": \"home-\""),
        ("port", "\"port\": \"80/tcp\""),
    ] {
        let members = fine.replace(
            &fine
                .split(", ")
                .find(|part| part.starts_with(&format!("\"{member}\"")))
                .expect("a member")
                .to_owned(),
            bad,
        );
        let error = record::read(one(&members).as_bytes()).expect_err(member);
        assert!(
            matches!(&error, record::Error::Unfit { list: "connection", index: 1, member: named, .. } if *named == member),
            "{member}: {}",
            atomos_error::said(&error)
        );
    }
}

#[test]
fn a_coverage_run_s_services_are_read_as_written_each_with_its_shares_or_why_none() {
    // Decision 0277 §9, roadmap M3.155. Technique: the record's documented
    // example (the module's), a round trip through the writer, and the join
    // of two machines' services. Oracle: the documented form -- a service's
    // shares, or the sentence that says why no coverage was recorded,
    // never a share of 0.
    let documented = br#"{"connections": [],
        "services": [{"machine": "sensor01", "service": "readings",
                      "recorded": {"lines": {"covered": 7, "of": 9},
                                   "functions": {"covered": 2, "of": 3}}},
                     {"machine": "sensor01", "service": "export",
                      "unrecorded": "the service does not exit on SIGTERM"}]}"#;
    let read = record::read(documented).expect("read");
    let recorded = record::Outcome::Recorded {
        lines: record::Share { covered: 7, of: 9 },
        functions: record::Share { covered: 2, of: 3 },
    };
    assert_eq!(read.of_service("sensor01", "readings"), Some(&recorded));
    assert_eq!(
        read.of_service("sensor01", "export"),
        Some(&record::Outcome::Unrecorded(
            "the service does not exit on SIGTERM".to_owned()
        ))
    );
    assert_eq!(read.of_service("sensor02", "readings"), None);
    assert_eq!(
        record::read(read.json().as_bytes()).expect("read again"),
        read
    );
    assert!(
        read.json().contains(
            "\"service\": \"export\",\n      \"unrecorded\": \"the service does not exit on \
             SIGTERM\""
        ),
        "{}",
        read.json()
    );
    let joined = Record::default().measured(vec![read.services[1].clone()]);
    let joined = joined.measured(read.services.clone());
    assert_eq!(joined.services, read.services, "each once, in order");
}

#[test]
fn a_service_measured_that_is_not_one_is_refused_naming_what_is_wrong() {
    // Technique: one equivalence partition per refusal of a service: its
    // names, more covered than there are, both outcomes or neither, a
    // reason empty or on two lines, a member unknown. Oracle: the record's
    // documented form, and the member each refusal names.
    let one = |members: &str| format!("{{\"connections\": [], \"services\": [{{{members}}}]}}");
    let named = "\"machine\": \"gw\", \"service\": \"pages\"";
    let recorded = "\"recorded\": {\"lines\": {\"covered\": 1, \"of\": 2}, \"functions\": \
                    {\"covered\": 0, \"of\": 0}}";
    let unrecorded = "\"unrecorded\": \"Python is not measured yet\"";
    for (member, members) in [
        (
            "machine",
            format!("\"machine\": \"Gw\", \"service\": \"pages\", {unrecorded}"),
        ),
        (
            "service",
            format!("\"machine\": \"gw\", \"service\": \"-\", {unrecorded}"),
        ),
        (
            "lines",
            format!(
                "{named}, {}",
                recorded.replace("\"covered\": 1", "\"covered\": 3")
            ),
        ),
        (
            "functions",
            format!(
                "{named}, {}",
                recorded.replace("\"covered\": 0", "\"covered\": 1")
            ),
        ),
        ("unrecorded", format!("{named}, {recorded}, {unrecorded}")),
        ("recorded", named.to_owned()),
        ("unrecorded", format!("{named}, \"unrecorded\": \" \"")),
        ("unrecorded", format!("{named}, \"unrecorded\": \"a\\nb\"")),
    ] {
        let error = record::read(one(&members).as_bytes()).expect_err(&members);
        assert!(
            matches!(&error, record::Error::Unfit { list: "service", index: 1, member: refused, .. } if *refused == member),
            "{member}: {}",
            atomos_error::said(&error)
        );
    }
    assert!(matches!(
        record::read(one(&format!("{named}, {unrecorded}, \"percent\": 0")).as_bytes()),
        Err(record::Error::Malformed { .. })
    ));
    assert!(matches!(
        record::read(b"{\"connections\": []}"),
        Err(record::Error::Malformed { .. })
    ));
}
