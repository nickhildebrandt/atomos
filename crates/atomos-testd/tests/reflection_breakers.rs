// SPDX-License-Identifier: Apache-2.0

//! The breakers of the reflector's claims (`reflect:*`, roadmap M5.68)
//! change the reflector's table as they say: each lays a copy of the table
//! over it for the reflector's unit alone, made by a `sed` script over the
//! table as the build writes it. Here the script is run on such a table --
//! the program's own JSON of the pairs the configuration derives -- and
//! the copy read back by the program's own reader: one it starts with,
//! which no longer lets the claim's announcement through, or, for
//! `one_way`, which now has the pair the other way.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::str::FromStr;

use atomos_config::expectations::{Breaker, Check, Expectation, Why, derive};
use atomos_config::reflection::TABLE;
use atomos_config::schema::Config;
use atomos_config::schema::firewall::Protocol;
use atomos_interface_name::InterfaceName;
use atomos_reflect::table::{self, Port, Table};
use atomos_test_world::answer::Outcome;

/// A project of two networks a router provides, and the one the internet
/// reaches into.
const PROJECT: &str = "domain: home.arpa\nnetworks:\n  - name: office\n    vlan: 10\n    \
                       range: 10.0.1.0/24\n  - name: printers\n    vlan: 20\n    range: \
                       10.0.2.0/24\n  - name: uplink\n    internet: exposed\n";

/// The router of [`PROJECT`], with `routes` as its file writes them.
fn router(routes: &str) -> Config {
    let file = format!(
        "networks:\n  - network: office\n    role: provider\n  - network: printers\n    role: \
         provider\n  - network: uplink\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  \
         unlock: passphrase\nfirewall:\n  routes:\n{routes}"
    );
    atomos_config::recommended::on(PROJECT, &file)
        .unwrap_or_else(|error| panic!("the router:\n{}", atomos_error::said(&error)))
}

/// The router of a project whose one network, `office`, keeps its clients
/// apart, and a machine of the project's on it at 10.0.1.20 answering SSH
/// there: an opening its clients reach through the router.
fn within_office() -> Config {
    let project = "name: home\ndomain: home.arpa\nsites:\n  - name: berlin\n    timezone: \
                   Europe/Berlin\nnetworks:\n  - name: office\n    vlan: 10\n    range: \
                   10.0.1.0/24\nmachines:\n  - name: gw\n    instances: one\n  - name: files\n    \
                   instances: one\n";
    let router = "networks:\n  - network: office\n    role: provider\nvault:\n  unlock: \
                  passphrase\n";
    let files = "networks:\n  - network: office\n    address: 10.0.1.20\nusers:\n  - name: \
                 lena\n    shell: /bin/bash\n    service: false\nssh:\n  reachable_from: \
                 [office]\n  users:\n    - user: lena\n      keys:\n        - ssh-ed25519 \
                 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse lena@desk\n";
    atomos_config::recommended::by_name(project, &[("gw", router), ("files", files)])
        .unwrap_or_else(|error| panic!("the project:\n{}", atomos_error::said(&error)))
        .swap_remove(0)
}

/// The table the build writes for `config`: the pairs the configuration
/// derives, in the program's own form.
fn table_of(config: &Config) -> Table {
    let networks = atomos_config::reflection::networks(config)
        .into_iter()
        .map(|network| table::Network {
            name: InterfaceName::read(network.name.as_bytes())
                .unwrap_or_else(|refused| panic!("{}", atomos_error::said(&refused))),
            address: Ipv4Addr::from(network.address),
            prefix: network.prefix,
            routers: network.routers.into_iter().map(Ipv4Addr::from).collect(),
        })
        .collect();
    let pairs = atomos_config::reflection::pairs(config)
        .into_iter()
        .map(|pair| table::Pair {
            announcer: pair.announcer,
            listener: pair.listener,
            reach: pair
                .reach
                .into_iter()
                .map(|reach| table::Reach {
                    host: reach.host.map(|host| host.parse().expect("an address")),
                    ports: reach.ports.map_or(table::Ports::Every, |ports| {
                        table::Ports::Listed(
                            ports
                                .into_iter()
                                .map(|(protocol, number)| Port {
                                    transport: match protocol {
                                        Protocol::Tcp => table::Transport::Tcp,
                                        Protocol::Udp => table::Transport::Udp,
                                    },
                                    number,
                                })
                                .collect::<BTreeSet<_>>(),
                        )
                    }),
                })
                .collect(),
        })
        .collect();
    Table {
        search_port: atomos_config::openings::REFLECTOR_SEARCH_PORT,
        networks,
        pairs,
    }
}

/// The table `claim`'s breaker lays over `table`, as the program reads it:
/// its `sed`, up to where it writes the copy, run on the table in a
/// directory of the test's own -- and the outcome the breaker says its
/// fault makes of the claim.
fn broken(claim: &Expectation, table: &Table) -> (Table, Outcome) {
    let Breaker::Commands {
        breaks, outcome, ..
    } = &claim.breaker
    else {
        panic!("{}: {:?}", claim.id, claim.breaker);
    };
    let (copying, _) = breaks.split_once(" && ").expect("the copy first");
    let scratch = tempfile::tempdir().expect("a directory");
    let (from, to) = (
        scratch.path().join("table.json"),
        scratch.path().join("broken.json"),
    );
    std::fs::write(&from, table.json()).expect("the table");
    let copy = copying
        .split(" > ")
        .last()
        .expect("where the copy goes")
        .to_owned();
    let copying = copying
        .replace(&format!("'{TABLE}'"), &format!("'{}'", from.display()))
        .replace(&copy, &format!("'{}'", to.display()));
    let ran = atomos_testkit::run::Run::new("sh")
        .args(["-c", &copying])
        .output()
        .expect("sh runs");
    assert!(ran.status.success(), "{}: {copying}", claim.id);
    let copy = table::read(&std::fs::read(&to).expect("the copy")).unwrap_or_else(|error| {
        panic!(
            "{}: the copy is refused: {}",
            claim.id,
            atomos_error::said(&error)
        )
    });
    (copy, *outcome)
}

/// The claims of the reflector's of `config`.
fn reflected(config: &Config) -> Vec<Expectation> {
    derive(config)
        .into_iter()
        .filter(|claim| claim.id.starts_with("reflect:"))
        .collect()
}

/// Whether `table`'s pair from `announcer` to `listener` lets `port` at
/// `address` through, as the device at that address announces it.
fn allows(table: &Table, pair: (&str, &str), address: &str, port: &str) -> bool {
    allows_from(table, pair, (address, address), port)
}

/// Whether `table`'s pair from `announcer` to `listener` lets `port` at
/// `address` through, as `sender` announces it.
fn allows_from(
    table: &Table,
    (announcer, listener): (&str, &str),
    (sender, address): (&str, &str),
    port: &str,
) -> bool {
    let network = table.network(announcer).expect("the announcer");
    let (sender, address) = (
        sender.parse().expect("an address"),
        address.parse().expect("an address"),
    );
    table
        .pairs
        .iter()
        .find(|pair| pair.announcer == announcer && pair.listener == listener)
        .is_some_and(|pair| {
            pair.allows(
                network,
                sender,
                address,
                Port::from_str(port).expect("a port"),
            )
        })
}

#[test]
fn each_breaker_lays_a_table_the_reflector_reads_and_that_lets_its_announcement_no_longer_through()
{
    // Technique: decision table over the claims of a pair narrowed to
    // ports, of one reaching every port, and of one within a network to a
    // machine's opening. Oracle: the program's own
    // reader of its table, and its pair's `allows` -- the claim's seen
    // port let through by the table as built and not by the breaker's,
    // which still reads; `one_way`'s pair the other way there after it,
    // and not before. On the heap: three whole configurations are more
    // than a test's stack is to hold (clippy's `large_stack_arrays`).
    let configurations = vec![
        router(
            "    - from: office\n      to: printers\n      ports: [tcp/631, tcp/632, udp/5353]\n",
        ),
        router("    - from: office\n      to: printers\n"),
        within_office(),
    ]
    .into_boxed_slice();
    for (config, claimed) in configurations.iter().zip([4, 4, 1]) {
        let table = table_of(config);
        table::read(table.json().as_bytes()).expect("the table as built reads");
        let claims = reflected(config);
        assert_eq!(claims.len(), claimed, "{claims:?}");
        for claim in &claims {
            // Announced at the machine's address where it names one, and
            // else at a device's of the announcer's.
            let device = |host: &Option<String>| {
                host.clone().unwrap_or_else(|| {
                    if claim.id.starts_with("reflect:one_way/") {
                        "10.0.1.200".to_owned()
                    } else {
                        "10.0.2.200".to_owned()
                    }
                })
            };
            if let Breaker::Unbreakable(why, _) = &claim.breaker {
                // Within a network: no table makes the reflector pass what a
                // client says of the machine, which its own tests show; the
                // table as built admits the machine saying it of itself.
                assert_eq!(*why, Why::Elsewhere, "{}", claim.id);
                let Check::Reflected {
                    announcer,
                    listener,
                    seen: None,
                    unseen: Some(unseen),
                    ..
                } = &claim.check
                else {
                    panic!("{}: {:?}", claim.id, claim.check);
                };
                let pair = (announcer.as_str(), listener.as_str());
                let (port, host) = (unseen.port.written(), device(&unseen.host));
                assert!(allows(&table, pair, &host, &port), "{}", claim.id);
                assert!(
                    !allows_from(&table, pair, ("10.0.1.200", &host), &port),
                    "{}: spoken for",
                    claim.id
                );
                continue;
            }
            let (copy, outcome) = broken(claim, &table);
            match &claim.check {
                Check::Reflected {
                    announcer,
                    listener,
                    seen: Some(seen),
                    ..
                }
                | Check::ReflectedUnderFlood {
                    announcer,
                    listener,
                    announced: seen,
                } => {
                    let pair = (announcer.as_str(), listener.as_str());
                    let (port, at) = (seen.port.written(), device(&seen.host));
                    assert!(allows(&table, pair, &at, &port), "{}", claim.id);
                    assert!(!allows(&copy, pair, &at, &port), "{}", claim.id);
                    // Another answer where the copy lets through what is to
                    // be withheld, as the prober meets it; else nothing of
                    // what the listener waits for comes.
                    let withheld_passed = matches!(
                        &claim.check,
                        Check::Reflected { unseen: Some(unseen), .. }
                            if allows(&copy, pair, &device(&unseen.host), &unseen.port.written())
                    );
                    let met = if withheld_passed {
                        Outcome::Otherwise
                    } else {
                        Outcome::Silent
                    };
                    assert_eq!(outcome, met, "{}", claim.id);
                }
                Check::Reflected {
                    announcer,
                    listener,
                    seen: None,
                    unseen: Some(unseen),
                    ..
                } => {
                    let pair = (announcer.as_str(), listener.as_str());
                    let (port, at) = (unseen.port.written(), device(&unseen.host));
                    assert!(!allows(&table, pair, &at, &port), "{}", claim.id);
                    assert!(allows(&copy, pair, &at, &port), "{}", claim.id);
                    assert_eq!(outcome, Outcome::Otherwise, "{}", claim.id);
                }
                other => panic!("{}: {other:?}", claim.id),
            }
        }
    }
}
