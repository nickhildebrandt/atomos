// SPDX-License-Identifier: Apache-2.0

//! The tests of the claims' wire format: each kind of line written and
//! read back, refused where the document refuses it, and the world a
//! machine is told. Apart from the writer and the reader so that each file
//! stays within CONTRIBUTING.md 5d rule 10's 3,000 lines.

#![cfg(test)]

use atomos_test_world::claim::{NetworkRole, WindowScale};

use super::super::{
    Addressed, Argv, Beside, Breaker, Check, Expectation, Flood, Level, LinkLayer, MachineName,
    Origin, Outcome, PathKind, Shared,
};
use super::write;
use crate::error::Error;
use crate::recommended::on;
use crate::schema::Config;

/// The machine `gw`'s file `source`, as the one machine of a project
/// that declares nothing else.
fn alone(source: &str) -> Result<Config, Error> {
    crate::recommended::alone("gw.atomos.yaml", "gw", source)
}

fn claim(check: Check) -> Expectation {
    Expectation {
        breaker: Breaker::OfItsKind,
        id: "area:facet".to_owned(),
        level: Level::Two,
        origin: Origin::at(
            "hostname",
            crate::error::Location {
                line: 17,
                column: 11,
            },
        ),
        check,
    }
}

/// Requirement decision 0277 §3, the line format of docs/boot/testd.md
/// as the oracle: partition of a test of steps' lines -- the test with
/// its steps' roles, and each act, a unit restarted, a disturbance by
/// its word and a machine upgraded -- each read back by the one reader
/// of them, `atomos_test_world::steps`.
#[test]
fn a_test_of_steps_and_its_acts_are_written_as_the_specification_says() {
    use atomos_test_world::steps::Role;

    use crate::expectations::Action;

    let lines = [
        Check::Steps(vec![Role::Check, Role::Act, Role::CheckedAct]),
        Check::Act(Action::Restart("readings.service".to_owned())),
        Check::Act(Action::Disturb("dhcp".to_owned())),
        Check::Act(Action::Upgrade("sensor01".to_owned())),
    ]
    .map(|check| atomos_test_world::claim::fields(&check).join("\t"));
    assert_eq!(
        lines,
        [
            "steps\tcheck\tact\tchecked-act",
            "restart\treadings.service",
            "disturb\tdhcp",
            "upgrade\tsensor01",
        ]
    );
}

/// Requirement M3.150, the line format of docs/boot/testd.md as the
/// oracle: a request with its method, its media type and the file its
/// content is read from -- the content itself `-`, which `atomos test`
/// fills in -- a node with its value and one without, a certificate's
/// horizon in seconds, and a journal's line by each of its three.
#[test]
fn the_new_lines_are_written_as_the_specification_says() {
    use crate::expectations::{Body, CertFrom, Holding, LoggedBy, PageFrom};

    let page = PageFrom {
        network: "lan".to_owned(),
        on: "lan".to_owned(),
        url: "http://x/readings".to_owned(),
        method: "PUT".to_owned(),
        body: Some(Body {
            from: "tests/a reading.json".to_owned(),
            media_type: "application/json",
            content: None,
        }),
        status: 201,
        holds: Holding::Status,
        seconds: 10,
        answered: true,
    };
    let node = PageFrom {
        method: "GET".to_owned(),
        body: None,
        status: 200,
        holds: Holding::Node {
            path: "$.state".to_owned(),
            value: Some("up".to_owned()),
        },
        answered: false,
        ..page.clone()
    };
    let lines = [
        Check::Page(page),
        Check::Page(PageFrom {
            holds: Holding::Node {
                path: "$[?@.a == 'b\tc']".to_owned(),
                value: None,
            },
            ..node.clone()
        }),
        Check::Page(node),
        Check::Certified(CertFrom {
            network: "lan".to_owned(),
            on: "lan".to_owned(),
            name: "x.example".to_owned(),
            port: 4460,
            valid_for: Some(86_400),
            answered: true,
        }),
        Check::Logged(LoggedBy {
            unit: "a.service".to_owned(),
            contains: Some("Started".to_owned()),
            message_id: Some("39f53479d3a045ac8e11786248231fbf".to_owned()),
            severity: Some(atomos_journal::Priority::Error),
            logged: false,
        }),
    ]
    .map(|check| write(&[claim(check)]));
    let head = "area:facet\t2\thostname:17:11\t";
    assert_eq!(
        lines,
        [
            "http\tlan\tlan\thttp://x/readings\t201\t10\tPUT\tapplication/json\t\
             tests/a reading.json\t-",
            "http-node-not\tlan\tlan\thttp://x/readings\t200\t10\tGET\t-\t-\t-\t\
             $[?@.a == 'b\\tc']",
            "http-node-not\tlan\tlan\thttp://x/readings\t200\t10\tGET\t-\t-\t-\t$.state\t\
             up",
            "tls\tlan\tlan\tx.example\t4460\t86400",
            "journal-not\ta.service\terr\t39f53479d3a045ac8e11786248231fbf\tStarted",
        ]
        .map(|line| format!("{head}{line}\n"))
    );
}

#[test]
fn a_port_is_written_with_its_protocol() {
    // A resolver and a clock answer on UDP; a TCP connection to either
    // says nothing about them, so the harness has to be told which.
    let written = write(&[claim(Check::PortNotReachableFrom {
        network: "guests".to_owned(),
        on: "private".to_owned(),
        port: atomos_port::Port::udp(123),
    })]);
    assert!(
        written.contains("\tport-closed\tguests\tudp/123\tprivate"),
        "{written}"
    );
}

#[test]
fn a_claim_about_room_is_written_with_its_bytes_and_its_bound() {
    // Technique: partition -- memory and a file system, each bound.
    // Oracle: docs/boot/testd.md's kinds, as the daemon reads them.
    for (check, line) in [
        (
            Check::MemoryAvailable {
                bytes: 1_073_741_824,
                at_least: true,
            },
            "\tmemory-available\t1073741824\tat-least",
        ),
        (
            Check::MemoryAvailable {
                bytes: 1,
                at_least: false,
            },
            "\tmemory-available\t1\tless-than",
        ),
        (
            Check::SpaceAvailable {
                path: "/var".to_owned(),
                bytes: 4096,
                at_least: true,
            },
            "\tspace-available\t/var\t4096\tat-least",
        ),
        (
            Check::SpaceAvailable {
                path: "/srv".to_owned(),
                bytes: 0,
                at_least: false,
            },
            "\tspace-available\t/srv\t0\tless-than",
        ),
    ] {
        let written = write(&[claim(check)]);
        assert!(written.contains(line), "{written}");
    }
}

#[test]
fn a_claim_about_a_link_s_neighbour_is_written_with_the_link_and_the_network() {
    // Technique: partition -- told and not told. Oracle:
    // docs/boot/testd.md's kinds, as the daemon reads them.
    for (told, line) in [
        (true, "\tneighbour-told\tlan\tlan\n"),
        (false, "\tneighbour-untold\tlan\tfibre\n"),
    ] {
        let written = write(&[claim(Check::NeighbourTold {
            link: "lan".to_owned(),
            network: if told { "lan" } else { "fibre" }.to_owned(),
            told,
        })]);
        assert!(written.ends_with(line), "{written}");
    }
}

/// Verifies: REQ-TEST-875. Technique: partition. Oracle: specification.
/// The port and another, a key held, a peer by its key exactly and any
/// peer among its own: each written as docs/boot/testd.md's kinds say and
/// the daemon reads them.
#[test]
fn a_claim_about_a_wireguard_device_is_written_with_its_fields() {
    for (check, line) in [
        (
            Check::WireguardListens {
                device: "vpn".to_owned(),
                port: 51820,
                another: 51822,
            },
            "\twireguard-listens\tvpn\t51820\t51822\n",
        ),
        (
            Check::WireguardKeyed {
                device: "vpn".to_owned(),
            },
            "\twireguard-keyed\tvpn\n",
        ),
        (
            Check::WireguardPeer {
                device: "vpn".to_owned(),
                key: Some("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=".to_owned()),
                exactly: true,
                allowed: vec!["10.99.0.2/32".to_owned()],
            },
            "\twireguard-peer\tvpn\tAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\texactly\t10.99.0.2/32\n",
        ),
        (
            Check::WireguardPeer {
                device: "ber-ham".to_owned(),
                key: None,
                exactly: false,
                allowed: vec!["192.168.20.0/24".to_owned(), "192.168.30.0/24".to_owned()],
            },
            "\twireguard-peer\tber-ham\t-\tamong\t192.168.20.0/24\t192.168.30.0/24\n",
        ),
    ] {
        let written = write(&[claim(check)]);
        assert!(written.ends_with(line), "{written}");
    }
    // A device's joining is broken by its peer taken away, on the breakers
    // file's line of its own.
    assert_eq!(
        super::breakers(&[Expectation {
            breaker: Breaker::WireguardPeerRemoved {
                device: "vpn".to_owned(),
                key: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=".to_owned(),
                outcome: Outcome::Silent,
            },
            ..claim(Check::ArcLimits { share: 50 })
        }]),
        "area:facet\twireguard-peer-removed\tvpn\tAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\t\
         silent\n"
    );
    // And its joining by its preshared key, by that key changed, on a line
    // of its own too.
    assert_eq!(
        super::breakers(&[Expectation {
            breaker: Breaker::WireguardPresharedChanged {
                device: "vpn".to_owned(),
                key: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=".to_owned(),
                outcome: Outcome::Silent,
            },
            ..claim(Check::ArcLimits { share: 50 })
        }]),
        "area:facet\twireguard-preshared-changed\tvpn\t\
         AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\tsilent\n"
    );
}

#[test]
fn a_claim_about_the_arc_is_written_with_its_share() {
    // Oracle: docs/boot/testd.md's kinds, as the daemon reads them.
    let written = write(&[claim(Check::ArcLimits { share: 50 })]);
    assert!(written.contains("\tarc-limits\t50\n"), "{written}");
}

#[test]
fn a_claim_is_its_id_its_level_where_it_came_from_and_what_to_do() {
    let written = write(&[claim(Check::FileContains {
        path: "/etc/hostname".to_owned(),
        needle: "gw01".to_owned(),
    })]);
    // The line the specification shows, read from it rather than copied:
    // the daemon's reader is tested against the same line.
    let documented = include_str!("../../../../../docs/boot/testd.md")
        .lines()
        .find(|line| line.starts_with("area:facet\t"))
        .expect("the specification shows an example line");
    assert_eq!(written, format!("{documented}\n"));
}

#[test]
fn a_path_claim_says_which_kind_of_thing_it_asks_for() {
    for (kind, word) in [
        (PathKind::Anything, "anything"),
        (PathKind::File, "file"),
        (PathKind::Directory, "directory"),
        (PathKind::CharacterDevice, "character-device"),
    ] {
        let written = write(&[claim(Check::PathIs {
            path: "/srv/site".to_owned(),
            kind,
        })]);
        assert_eq!(
            written,
            format!("area:facet\t2\thostname:17:11\tpath-is\t/srv/site\t{word}\n")
        );
    }
}

#[test]
fn a_claim_from_a_default_says_so_rather_than_naming_a_line() {
    let written = write(&[Expectation {
        breaker: Breaker::OfItsKind,
        origin: Origin::defaulted("ssh"),
        ..claim(Check::ArtefactExists {
            kind: "uki".to_owned(),
        })
    }]);
    assert_eq!(written, "area:facet\t2\tssh:-\tartefact\tuki\n");
}

#[test]
fn a_command_is_the_needle_and_then_the_argument_vector() {
    // The vector is however long it is, so it goes last and nothing after
    // it needs counting.
    let written = write(&[claim(Check::CommandOutputContains {
        argv: Argv::new(["hostname", "--fqdn"]),
        needle: "gw01.example".to_owned(),
    })]);
    assert_eq!(
        written,
        "area:facet\t2\thostname:17:11\tcommand-contains\tgw01.example\thostname\t--fqdn\n"
    );
    // A refusal the same way: the words it is refused with, then the
    // vector.
    let written = write(&[claim(Check::CommandRefused {
        argv: Argv::new(["busctl", "call"]),
        needle: "Access denied".to_owned(),
    })]);
    assert_eq!(
        written,
        "area:facet\t2\thostname:17:11\tcommand-refused\tAccess denied\tbusctl\tcall\n"
    );
}

#[test]
fn a_name_asked_anew_is_the_name_and_then_what_its_answer_holds() {
    let written = write(&[claim(Check::AnswersAnew {
        name: "reached.example".to_owned(),
        answer: "192.0.2.7".to_owned(),
    })]);
    assert_eq!(
        written,
        "area:facet\t2\thostname:17:11\tanswers-anew\treached.example\t192.0.2.7\n"
    );
}

#[test]
fn the_networks_are_a_line_each_as_the_document_shows() {
    let config = on(
        "domain: home.arpa\nnetworks:\n  - name: uplink\n    internet: exposed\n  - name: \
         private\n    range: 192.168.10.0/24\n    vlan: 10\n    dhcp: \
         192.168.10.100-192.168.10.200\n",
        "vault:\n  unlock: passphrase\nnetworks:\n  - network: uplink\n  - network: private\n    \
         role: provider\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
    )
    .expect("parses");
    // The example in the document, which is the specification.
    let documented: Vec<&str> = include_str!("../../../../../docs/boot/testd.md")
        .lines()
        .skip_while(|line| !line.starts_with("uplink\t"))
        .take_while(|line| !line.starts_with("```"))
        .collect();
    assert_eq!(super::networks(&config), Ok(documented.join("\n") + "\n"));
}

#[test]
fn a_network_that_names_its_socket_carries_it_and_how_it_arrives() {
    let config = on(
        "networks:\n  - name: uplink\n    internet: exposed\n",
        "target: vm\nnetworks:\n  - network: uplink\n    socket: pci-0000:00:10.0\n    \
         tagged: false\n",
    )
    .expect("parses");
    assert_eq!(
        super::networks(&config),
        Ok("uplink\tconsumer\tdhcp\t-\texposed\t-\tpci-0000:00:10.0\tuntagged\t-\t-\n".to_owned())
    );
    // Behind somebody else's router, with the range it hands out of.
    let behind = on(
        "networks:\n  - name: home\n    internet: outbound\n    range: 192.168.1.0/24\n",
        "networks:\n  - network: home\n",
    )
    .expect("parses");
    assert_eq!(
        super::networks(&behind),
        Ok("home\tconsumer\tdhcp\t-\toutbound\t-\t-\t-\t192.168.1.0/24\t-\n".to_owned())
    );
    // Each of several ways out with its place (Q-272).
    let ordered = on(
        "networks:\n  - name: home\n    internet: outbound\n  - name: lte\n    internet: \
         outbound\n",
        "networks:\n  - network: home\n    priority: 1\n  - network: lte\n    priority: 2\n",
    )
    .expect("parses");
    assert_eq!(
        super::networks(&ordered),
        Ok("home\tconsumer\tdhcp\t-\toutbound\t-\t-\t-\t-\t1\n\
            lte\tconsumer\tdhcp\t-\toutbound\t-\t-\t-\t-\t2\n"
            .to_owned())
    );
}

#[test]
fn the_bindings_are_read_back_out_of_the_lines_the_document_shows() {
    let documented: Vec<&str> = include_str!("../../../../../docs/boot/testd.md")
        .lines()
        .skip_while(|line| !line.starts_with("uplink\t"))
        .take_while(|line| !line.starts_with("```"))
        .collect();
    let read = super::bindings(&(documented.join("\n") + "\n")).expect("read");
    assert_eq!(
        read,
        [
            super::Binding {
                network: "uplink".to_owned(),
                socket: None,
                tagged: false,
            },
            super::Binding {
                network: "private".to_owned(),
                socket: None,
                tagged: false,
            },
        ]
    );
    let bound = super::bindings(
        "uplink\tconsumer\tdhcp\t-\texposed\t-\tpci-0000:00:10.0\tuntagged\t-\t-\n\
         lan\tprovider\t10.0.0.1/24\t10\t-\t-\t52:54:00:00:30:02\ttagged\t-\t-\n",
    )
    .expect("read");
    assert_eq!(bound[0].socket.as_deref(), Some("pci-0000:00:10.0"));
    assert!(!bound[0].tagged);
    assert_eq!(bound[1].socket.as_deref(), Some("52:54:00:00:30:02"));
    assert!(bound[1].tagged);
}

#[test]
fn a_networks_line_that_is_not_one_is_refused_by_its_number() {
    assert_eq!(
        super::bindings("uplink\tconsumer\n").map_err(|error| error.to_string()),
        Err("line 1 has no column `address`: write it, a tab before it".to_owned())
    );
    // A column more than the file's ten, which no reader passes over: read,
    // its networks would all be none.
    assert_eq!(
        super::bindings("a\tb\tc\td\te\tf\tg\t-\t-\t-\televenth\n")
            .map_err(|error| error.to_string()),
        Err("line 1 has more columns than its 10, from `eleventh` on".to_owned())
    );
    assert_eq!(
        super::bindings("a\tb\tc\td\te\tf\tg\tsometimes\t-\t-\n")
            .map_err(|error| error.to_string()),
        Err("line 1: \"sometimes\" is neither tagged, untagged nor -".to_owned())
    );
    assert_eq!(super::bindings(""), Ok(Vec::new()));
}

#[test]
fn a_field_reads_back_as_it_was_before_it_was_escaped() {
    for field in ["plain", "a\tb", "two\nlines", "back\\slash", "\\t"] {
        assert_eq!(super::unescape(&super::escape(field)), field);
    }
}

#[test]
fn a_network_of_its_own_wireguard_makes_is_a_tunnel_line_of_the_world() {
    // Q-159: the world joins it through the tunnel, and the prober stands
    // on it as a device does, at the machine's address there.
    let tunnelled = |range: &str| {
        on(
            &format!(
                "domain: home.arpa\nnetworks:\n  - name: uplink\n    internet: exposed\n  - \
                 name: vpn\n    range: {range}\n    vpn:\n      peers:\n        - name: \
                 sensor-hall\n          address: 10.99.0.2\n          key: \
                 AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n"
            ),
            "networks:\n  - network: uplink\n  - network: vpn\n    role: provider\ndns:\n  \
             upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n",
        )
        .expect("parses")
    };
    let mut config = tunnelled("10.99.0.0/24");
    let world = super::world(&config);
    // With its port and the address set aside for a device of the
    // test's own (Q-251): the highest nobody holds, the lowest being the
    // one the claims ask nobody answers for. No profile: the build bound
    // no machine, and its installer writes it.
    assert!(
        world.contains("\ntunnel\tvpn\t10.99.0.1/24\t51820\t10.99.0.254\t-\n"),
        "{world}"
    );
    assert_eq!(
        super::world_read(&world).map(|read| read.tunnels),
        Ok(vec![super::Tunnel {
            network: "vpn".to_owned(),
            address: "10.99.0.1/24".to_owned(),
            port: 51820,
            aside: Some("10.99.0.254".to_owned()),
            profile: None,
        }])
    );
    // And what the tunnel carries, which a test's hostile DHCP server aims
    // its routes at (attack-r7-1), read back as written.
    assert!(world.contains("\ncarried\tvpn\t10.99.0.0/24\n"), "{world}");
    assert_eq!(
        super::world_read(&world).map(|read| read.carried),
        Ok(vec![("vpn".to_owned(), "10.99.0.0/24".to_owned())])
    );
    // Bound, the machine's profile of the tunnel goes with it, its
    // keyfile's text whole -- escaped on the line and read back as it is
    // -- and none of another network's.
    let keyfile = "[connection]\nid=vpn\ntype=wireguard\n\n[wireguard-peer.AAEC]\nallowed-ips=10.99.0.2/32;\n";
    let profile = |path: &str, contents: &str| crate::machine::Profile {
        path: path.to_owned(),
        mode: 0o600,
        contents: contents.to_owned(),
    };
    config
        .bind(crate::machine::Machine {
            hostname: config.host_name().to_owned(),
            profiles: vec![
                profile(
                    "etc/NetworkManager/system-connections/uplink.nmconnection",
                    "[connection]\nid=uplink\n",
                ),
                profile(
                    "etc/NetworkManager/system-connections/vpn.nmconnection",
                    keyfile,
                ),
            ],
            bound: vec!["uplink".to_owned(), "vpn".to_owned()],
            tagged: Vec::new(),
            bonds: Vec::new(),
            sockets: Vec::new(),
        })
        .expect("one name");
    let bound = super::world(&config);
    assert!(
        bound.contains(&format!(
            "\ntunnel\tvpn\t10.99.0.1/24\t51820\t10.99.0.254\t{}\n",
            super::escape(keyfile)
        )),
        "{bound}"
    );
    assert_eq!(
        super::world_read(&bound).map(|read| read
            .tunnels
            .into_iter()
            .map(|tunnel| tunnel.profile)
            .collect::<Vec<_>>()),
        Ok(vec![Some(keyfile.to_owned())])
    );
    // A network with room for nobody but the machine and its peer sets
    // nothing aside, and carries no profile, bound or not: no test's own
    // device is let in by it.
    let mut full = tunnelled("10.99.0.0/30");
    let unbound = super::world(&full);
    full.machine.clone_from(&config.machine);
    assert_eq!(super::world(&full), unbound);
    assert!(
        super::world(&full).contains("\ntunnel\tvpn\t10.99.0.1/30\t51820\t-\t-\n"),
        "{}",
        super::world(&full)
    );
    assert!(super::world_read("tunnel\tvpn\t10.99.0.1/24\tport\t-\t-").is_err());
}

#[test]
fn a_wlan_is_a_radio_line_of_the_world_without_its_passphrase() {
    // The access point a test stands for: the name it broadcasts, and
    // where its passphrase is -- the vault's entry, never the secret.
    let config = on(
        "sites:\n  - name: here\n    timezone: UTC\n    country: AT\nnetworks:\n  - name: \
         shop\n    internet: outbound\n    wifi:\n      ssid: \
         'Cafe\\Guest'\n      passphrase: vault:wifi\n",
        "target: vm\nnetworks:\n  - network: shop\nhardware: [wifi]\nvault:\n  unlock: \
         hypervisor\n",
    )
    .expect("parses");
    let world = super::world(&config);
    // Escaped as every field is: the backslash twice. Its place the
    // project file's, where the machine takes the WLAN from: line 10, the
    // column the reference starts at.
    assert!(
        world.starts_with(
            "radio\tshop\tCafe\\\\Guest\twifi\tatomos.project.yaml: \
             networks.wifi.passphrase:10:19\n"
        ),
        "{world}"
    );
    assert_eq!(
        super::world_read(&world).map(|read| read.radios),
        Ok(vec![super::Radio {
            network: "shop".to_owned(),
            ssid: "Cafe\\Guest".to_owned(),
            entry: "wifi".to_owned(),
            place: Origin::in_the_project(
                "networks.wifi.passphrase",
                Some(crate::error::Location {
                    line: 10,
                    column: 19
                })
            ),
        }])
    );
    assert!(super::world_read("radio\tshop\tShop\twifi").is_err());
    // A place that is no origin -- a line without its column -- is refused
    // at its line, never handed on as a refusal's text.
    assert_eq!(
        super::world_read("radio\tshop\tShop\twifi\thostname:4\n").map(|read| read.radios),
        Err(super::Error::Unplaced {
            line: 1,
            said: "hostname:4".to_owned(),
            why: crate::expectations::Unsaid,
        })
    );
}

#[test]
fn a_world_its_test_dates_ahead_reads_back_with_its_offset_and_a_malformed_one_is_refused() {
    // Decision 0207's saved time: a test dates the world later than the
    // host by an `offset` line of its own, which `world` never writes.
    // Equivalence classes: none, ahead, behind, no count; oracle: the
    // count the line writes, and nought where the world has none.
    assert_eq!(
        super::world_read("clock\tptbtime1.ptb.de\n").map(|read| read.offset),
        Ok(0)
    );
    assert_eq!(
        super::world_read("clock\tptbtime1.ptb.de\noffset\t7862400000000000\n")
            .map(|read| (read.clocks, read.offset)),
        Ok((vec!["ptbtime1.ptb.de".to_owned()], 7_862_400_000_000_000))
    );
    assert_eq!(
        super::world_read("offset\t-86400000000000\n").map(|read| read.offset),
        Ok(-86_400_000_000_000)
    );
    let refused = super::world_read("clock\tptbtime1.ptb.de\noffset\tsoon\n");
    assert_eq!(
        refused,
        Err(super::Error::Unnumbered {
            line: 2,
            field: "soon".to_owned(),
            what: "count of nanoseconds",
        })
    );
    assert_eq!(
        refused.map(|_| ()).map_err(|error| error.to_string()),
        Err("line 2: \"soon\" is no count of nanoseconds".to_owned())
    );
}

#[test]
fn a_name_a_test_resolves_is_a_name_line_of_the_world() {
    // Q-186: the world has it, at the test's address or at its own.
    let config = on(
        "domain: home.arpa\nnetworks:\n  - name: uplink\n    internet: exposed\n  - name: \
         lan\n    range: 192.168.10.0/24\n    vlan: 10\n",
        "vault:\n  unlock: passphrase\nnetworks:\n  - network: uplink\n  - network: lan\n    \
         role: provider\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\ntests:\n  - name: \
         wiki\n    resolves: wiki.example.org\n    from: lan\n  - name: shop\n    resolves: \
         shop.example.net\n    address: 203.0.113.7\n    from: lan\n",
    )
    .expect("parses");
    let world = super::world(&config);
    assert!(
        world.contains("\nname\twiki.example.org\t-\nname\tshop.example.net\t203.0.113.7\n"),
        "{world}"
    );
    assert_eq!(
        super::world_read(&world).map(|read| read.names),
        Ok(vec![
            ("wiki.example.org".to_owned(), None),
            (
                "shop.example.net".to_owned(),
                Some("203.0.113.7".to_owned())
            ),
        ])
    );
}

#[test]
fn a_pool_of_a_machine_that_is_not_virtual_is_a_pool_line_of_the_world() {
    // Q-370: a test stands in a marked disk for each of its disks; a
    // virtual machine's pools are partitions of its own disk, which a
    // test lays on it as the installer does (decision 0141).
    let pools = "pools:\n  - name: data\n    disks: 2\n    datasets:\n      \
                 - name: srv\n        path: /srv\n  - name: logs\n    disks: 1\n    \
                 datasets:\n      - name: logs\n        \
                 path: /var/logs\n";
    let installed = alone(pools).expect("parses");
    let world = super::world(&installed);
    assert_eq!(
        world,
        "pool\tdata\t2\t671088640\npool\tlogs\t1\t671088640\n"
    );
    let members = |pool: &str, disks, least| super::Members {
        pool: pool.to_owned(),
        disks,
        least,
    };
    assert_eq!(
        super::world_read(&world).map(|read| read.pools),
        Ok(vec![
            members("data", 2, 640 << 20),
            members("logs", 1, 640 << 20)
        ])
    );
    let vm = alone(&format!(
        "target: vm\n{}",
        pools
            .replace("disks: 2\n", "disks: 1\n")
            .replace("disks: 1\n", "disks: 1\n    capacity: 1GiB\n")
    ))
    .expect("parses");
    let world = super::world(&vm);
    assert_eq!(
        world,
        "partition\tdata\t1073741824\npartition\tlogs\t1073741824\n"
    );
    let read = super::world_read(&world).expect("read");
    assert_eq!(
        read.partitions,
        [
            super::Partition {
                pool: "data".to_owned(),
                bytes: 1 << 30
            },
            super::Partition {
                pool: "logs".to_owned(),
                bytes: 1 << 30
            }
        ]
    );
    assert_eq!(read.pools, []);
    assert!(super::world_read("partition\tdata\tlarge").is_err());
    assert!(super::world_read("pool\tdata\ttwo\t536870912").is_err());
    assert!(super::world_read("pool\tdata\t2\tlarge").is_err());
    assert!(super::world_read("pool\tdata\t2").is_err());
}

/// Verifies: REQ-PLANE-20. Technique: syntax. Oracle: specification.
#[test]
fn a_floor_is_a_line_of_the_machine_s_memory_and_nvme_disk_and_none_where_it_asks_nothing() {
    // Q-513: the machine the plane runs on is held to 16 GiB and an NVMe
    // disk of 256 GB, which a test boots it on; a machine held to
    // nothing more than its image needs has no line.
    use atomos_hardware::requirements::Level;

    use crate::requirements::{PLANE_MEMORY, PLANE_NVME};
    let mut out = String::new();
    super::world::held_to(&mut out, &Level::default());
    assert_eq!(out, "");
    super::world::held_to(
        &mut out,
        &Level {
            memory: PLANE_MEMORY,
            nvme: PLANE_NVME,
            ..Level::default()
        },
    );
    assert_eq!(out, "floor\t17179869184\t256000000000\n");
    assert_eq!(
        super::world_read(&format!("clock\tptbtime1.ptb.de\n{out}")).map(|read| read.floor),
        Ok(Some(plane_s()))
    );
    // Memory alone is a line too, its NVMe disk `0`.
    let mut memory = String::new();
    super::world::held_to(
        &mut memory,
        &Level {
            memory: PLANE_MEMORY,
            ..Level::default()
        },
    );
    assert_eq!(memory, "floor\t17179869184\t0\n");
    assert_eq!(
        super::world_read("clock\tptbtime1.ptb.de\n").map(|read| read.floor),
        Ok(None)
    );
    // A number that is none is refused where it is.
    let refused =
        super::world_read("clock\tptbtime1.ptb.de\nfloor\tmuch\t0\n").expect_err("no memory");
    assert_eq!(
        refused.to_string(),
        "line 2: \"much\" is no size of a machine's memory"
    );
    assert!(super::world_read("floor\t17179869184\t-1\n").is_err());
    assert!(super::world_read("floor\t17179869184\n").is_err());
    assert_eq!(
        super::world_read("floor\t1\t0\nfloor\t2\t0\n").map(|_| ()),
        Err(super::Error::Again {
            line: 2,
            kind: "floor"
        })
    );
}

/// The floor of the Management Plane's machine, as a world reads it:
/// 16 GiB and an `NVMe` disk of 256 GB (Q-513).
fn plane_s() -> super::Floor {
    super::Floor {
        memory: 16 << 30,
        nvme: 256_000_000_000,
    }
}

/// Verifies: REQ-PLANE-14. Technique: partition. Oracle: specification.
#[test]
fn the_management_plane_s_machine_alone_has_a_floor_line_its_test_boots_it_on() {
    // Decision 0099 and Q-513: the plane's floor holds from the day it
    // is written, so its machine's world names 16 GiB and an NVMe disk
    // of 256 GB, and a machine of the plane's project that does not run
    // it -- or any other machine -- names nothing.
    use crate::project::plane::Management;
    let mut config = alone("").expect("parses");
    let world = super::world(&config);
    assert!(!world.contains("floor"), "{world}");
    config.management = Management::Consumer {
        plane: "gw".to_owned(),
    };
    assert!(!super::world(&config).contains("floor"));
    config.management = Management::Plane {
        perimeter: None,
        builds: None,
    };
    let world = super::world(&config);
    assert!(
        world.contains("floor\t17179869184\t256000000000\n"),
        "{world}"
    );
    assert_eq!(
        super::world_read(&world).map(|read| read.floor),
        Ok(Some(plane_s()))
    );
}

#[test]
fn a_page_the_project_asks_of_the_machine_is_a_page_line_of_the_world() {
    // M1.7: the world serves it as it is to be answered -- not one
    // turned round, nor one in the clear, which no machine asks, nor
    // another kind; and nothing the prober asks from a network.
    let mut config = on(
        "networks:\n  - name: lan\n    internet: none\n",
        "networks:\n  - network: lan\ntests:\n  - name: status\n    http: https://status.example.net/health?full=1#top\n    \
         contains: all well\n    from: lan\n  - name: wiki\n    http: \
         https://wiki.example.org:8443\n    status: 302\n    from: lan\n  - name: gone\n    \
         http: https://gone.example.org/\n    holds: false\n    from: lan\n  - name: ssh\n    \
         port: tcp/22\n    from: lan\n  - name: plain\n    http: http://plain.example.org/\n    \
         from: lan\n",
    )
    .expect("parses");
    assert!(
        !super::world(&config).contains("page\t"),
        "the prober's own"
    );
    config.asks = std::mem::take(&mut config.tests);
    let world = super::world(&config);
    assert_eq!(
        world,
        "page\tstatus.example.net\t443\t/health?full=1\t200\tall well\n\
         page\twiki.example.org\t8443\t/\t302\t\n"
    );
    assert_eq!(
        super::world_read(&world).map(|read| read.pages),
        Ok(vec![
            super::Page {
                host: "status.example.net".to_owned(),
                port: 443,
                path: "/health?full=1".to_owned(),
                status: 200,
                contains: Some("all well".to_owned()),
            },
            super::Page {
                host: "wiki.example.org".to_owned(),
                port: 8443,
                path: "/".to_owned(),
                status: 302,
                contains: None,
            },
        ])
    );
    assert!(super::world_read("page\twiki\t443\t/\tok\t").is_err());
    assert!(super::world_read("page\twiki\tport\t/\t200\t").is_err());
}

#[test]
fn a_resolver_is_written_with_the_name_it_proves_or_a_dash_in_the_clear() {
    // A name written, which the world's certificate is for; and in the
    // clear, a dash, which the prober serves on port 53 alone.
    for (written, proven) in [("dns.example.net", Some("dns.example.net")), ("none", None)] {
        let config = on(
            "domain: home.arpa\nnetworks:\n  - name: uplink\n    internet: exposed\n  \
             - name: private\n    range: 192.168.10.0/24\n    vlan: 10\n",
            &format!(
                "target: vm\nnetworks:\n  - network: uplink\n  - \
                 network: private\n    role: provider\ndns:\n  upstream: [192.0.2.53, \
                 192.0.2.54]\n  tls_name: {written}\nvault:\n  unlock: hypervisor\n"
            ),
        )
        .unwrap_or_else(|error| panic!("{written}: {}", atomos_error::said(&error)));
        let world = super::world(&config);
        let field = proven.unwrap_or("-");
        let lines = format!("resolver\t192.0.2.53\t{field}\nresolver\t192.0.2.54\t{field}\n");
        assert!(world.starts_with(&lines), "{world}");
        assert_eq!(
            super::world_read(&lines).map(|read| read.resolvers),
            Ok(["192.0.2.53", "192.0.2.54"]
                .map(|address| super::Resolver {
                    address: address.to_owned(),
                    proven: proven.map(str::to_owned),
                })
                .to_vec())
        );
    }
    assert!(super::world_read("resolver\t192.0.2.53\n").is_err());
}

#[test]
fn the_world_s_vault_line_reads_back_the_tpm_s_way() {
    // The test stands in for atomos Setup where the TPM opens the vault
    // (decision 0258).
    assert_eq!(
        super::world_read("vault\ttpm").map(|read| read.vault),
        Ok(Some(crate::schema::vault::Unlock::Tpm))
    );
}

#[test]
fn the_world_is_a_line_for_each_resolver_and_the_vault_as_the_document_shows() {
    let vaulted = |target: &str, unlock: &str| {
        on(
            "domain: home.arpa\nnetworks:\n  - name: uplink\n    internet: exposed\n  - name: \
             private\n    range: 192.168.10.0/24\n    vlan: 10\n",
            &format!(
                "target: {target}\nnetworks:\n  - network: uplink\n    pppoe:\n      \
                 username: office@isp.example\n      password: vault:isp\n  - network: \
                 private\n    role: provider\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n\
                 vault:\n  unlock: {unlock}\n"
            ),
        )
        .unwrap_or_else(|error| panic!("{unlock}: {}", atomos_error::said(&error)))
    };
    let documented: Vec<&str> = include_str!("../../../../../docs/boot/testd.md")
        .lines()
        .skip_while(|line| !line.starts_with("resolver\t"))
        .take_while(|line| !line.starts_with("```"))
        .collect();
    assert_eq!(
        super::world(&vaulted("vm", "hypervisor")),
        documented.join("\n") + "\n"
    );
    let nothing = alone("").expect("parses");
    assert_eq!(super::world(&nothing), "");
    // A person at its console, or the TPM, whose seal the test stands in
    // for atomos Setup with (decision 0258).
    assert!(super::world(&vaulted("vm", "passphrase")).ends_with("\nvault\tpassphrase\n"));
    assert!(super::world(&vaulted("installation", "tpm")).ends_with("\nvault\ttpm\n"));

    // And read back as a test reads it: what it stands in for.
    assert_eq!(
        super::world_read(&documented.join("\n")),
        Ok(super::World {
            resolvers: ["9.9.9.9", "149.112.112.112"]
                .map(|address| super::Resolver {
                    address: address.to_owned(),
                    proven: Some("dns.quad9.net".to_owned()),
                })
                .to_vec(),
            providers: vec![super::Provider {
                network: "uplink".to_owned(),
                account: "office@isp.example".to_owned(),
                entry: "isp".to_owned(),
            }],
            vault: Some(crate::schema::vault::Unlock::Hypervisor),
            clocks: crate::choices::TIME_SERVERS
                .iter()
                .map(|server| (*server).to_owned())
                .collect(),
            // A test's own line, which the build never writes.
            offset: 0,
            keeper: None,
            tunnels: Vec::new(),
            names: Vec::new(),
            pages: Vec::new(),
            pools: Vec::new(),
            partitions: Vec::new(),
            floor: None,
            radios: Vec::new(),
            gateways: Vec::new(),
            feeds: vec![super::Fed {
                feed: atomos_feeds::feed::Feed::Feodo,
                entry: None,
                collection: None,
            }],
            hub: None,
            telemetry: None,
            metered: false,
            security: None,
            fixtures: Vec::new(),
            members: Vec::new(),
            carried: Vec::new(),
            linked: Vec::new(),
        })
    );
    // A fixed public address's router, where the world stands on its
    // network (Q-275); and read back.
    let fixed = on(
        "networks:\n  - name: uplink\n    internet: exposed\n",
        "networks:\n  - network: uplink\n    address: 198.51.100.20/24\n    gateway: \
         198.51.100.1\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
    )
    .expect("parses");
    assert!(
        super::world(&fixed)
            .lines()
            .any(|line| line == "gateway\tuplink\t198.51.100.1"),
        "{}",
        super::world(&fixed)
    );
    assert_eq!(
        super::world_read(&super::world(&fixed)).map(|read| read.gateways),
        Ok(vec![("uplink".to_owned(), "198.51.100.1".to_owned())])
    );
    assert_eq!(super::world_read(""), Ok(super::World::default()));
    assert!(super::world_read("dyndns\tddclient\ta\tb\tc\td\t-").is_err());
    assert!(super::world_read("vault\tpin").is_err());
    assert!(super::world_read("clock").is_err());
    assert!(super::world_read("time\tnow").is_err());
    assert_eq!(
        super::world_read("feed\tspamhaus\t-\t-"),
        Err(super::Error::Feed {
            line: 1,
            word: "spamhaus".to_owned(),
        })
    );
}

#[test]
fn a_collection_s_feed_line_names_its_url_and_the_world_serves_it_there() {
    // Roadmap M5.175: the third field the collection's URL, `-` for every
    // other feed.
    assert_eq!(
        super::world_read("feed\turlhaus\tabuse-ch\t-").map(|read| read.feeds),
        Ok(vec![super::Fed {
            feed: atomos_feeds::feed::Feed::Urlhaus,
            entry: Some("abuse-ch".to_owned()),
            collection: None,
        }])
    );
    let url = "https://cti.example:8443/taxii2/collections/91a7b528-80eb-42ed-a74d-c6fbd5a26116/";
    let read = super::world_read(&format!("feed\tcollection\tcti\t{url}"))
        .map(|read| read.feeds)
        .expect("read");
    assert_eq!(
        read,
        [super::Fed {
            feed: atomos_feeds::feed::Feed::Collection,
            entry: Some("cti".to_owned()),
            collection: Some(url.to_owned()),
        }]
    );
    // Served at its host and port, its first page the world's list.
    assert_eq!(read[0].host(), "cti.example");
    assert_eq!(
        super::Fed {
            feed: atomos_feeds::feed::Feed::Drop,
            entry: None,
            collection: None,
        }
        .host(),
        "www.spamhaus.org"
    );
    let page = read[0].page("");
    assert!(
        page.starts_with(
            "page\tcti.example\t8443\t/taxii2/collections/91a7b528-80eb-42ed-a74d-c6fbd5a26116/\
             objects/?match%5Btype%5D=indicator\t200\t{"
        ),
        "{page}"
    );
    // An IPv6 literal is read as one host, never split at its colons, and
    // is no collection's (IPv6 is off on every atomos machine, Q-570): the
    // world serves no page at any part of it.
    let fed = super::Fed {
        feed: atomos_feeds::feed::Feed::Collection,
        entry: Some("cti".to_owned()),
        collection: Some(
            "https://[2001:db8::1]:8443/taxii2/collections/91a7b528-80eb-42ed-a74d-c6fbd5a26116/"
                .to_owned(),
        ),
    };
    let page = fed.page("");
    assert_eq!(fed.host(), "");
    assert!(
        !page.contains("taxii2") && !page.contains("8443") && !page.contains("db8"),
        "{page}"
    );
}

#[test]
fn the_world_serves_spamhaus_s_list_as_a_page_and_db_ip_s_packed_database_as_nothing_there() {
    let page = |feed| {
        super::Fed {
            feed,
            entry: None,
            collection: None,
        }
        .page("")
    };
    let drop = page(atomos_feeds::feed::Feed::Drop);
    assert!(drop.contains("www.spamhaus.org"), "{drop}");
    assert!(drop.contains("/drop/drop.txt\t200\t"), "{drop}");
    // Gzip is no text a page of the world's holds: its host answers 404,
    // so that the fetcher reached it and does not retry it.
    let countries = page(atomos_feeds::feed::Feed::Countries);
    assert!(
        countries.starts_with("page\tdownload.db-ip.com\t443\t/free/dbip-country-lite-")
            && countries.ends_with("\t404\t\n"),
        "{countries}"
    );
}

#[test]
fn a_kept_domain_is_a_line_naming_its_provider_and_where_its_secret_is() {
    // Q-135, Q-170: the prober stands for the provider, with the secret
    // the test's copy of the vault holds -- never in the line itself.
    let kept = |block: &str| {
        on(
            "domain: office.example.com\nnetworks:\n  - name: uplink\n    internet: exposed\n",
            &format!(
                "networks:\n  - network: uplink\nvault:\n  unlock: passphrase\ndyndns:\n{block}"
            ),
        )
        .expect("parses")
    };
    let rfc2136 = super::world(&kept(
        "  rfc2136: ns1.example.net\n  key_name: \
         office-update.example.net\n  key: vault:tsig\n",
    ));
    assert!(
        rfc2136.contains(
            "\ndyndns\trfc2136\tns1.example.net\toffice.example.com\t\
             office-update.example.net\ttsig\t-\n"
        ),
        "{rfc2136}"
    );
    let dyndns2 = super::world(&kept(
        "  dyndns2: https://dyndns.example.net/nic/update\n  username: \
         office\n  password: vault:dyndns\n  address_from: https://checkip.example.net\n",
    ));
    assert_eq!(
        super::world_read(&dyndns2).map(|read| read.keeper),
        Ok(Some(super::Keeper {
            protocol: crate::schema::dyndns::Protocol::Dyndns2,
            server: "https://dyndns.example.net/nic/update".to_owned(),
            domain: "office.example.com".to_owned(),
            account: "office".to_owned(),
            entry: "dyndns".to_owned(),
            address_from: Some("https://checkip.example.net".to_owned()),
        }))
    );
    assert_eq!(
        super::world_read(&rfc2136)
            .ok()
            .and_then(|read| read.keeper)
            .and_then(|keeper| keeper.address_from),
        None
    );
}

#[test]
fn a_shipped_journal_is_a_line_naming_its_receiver_where_the_shipper_is_built() {
    // Roadmap M7.5: a test's own receiver stands at the receiver's
    // name -- where the shipper is built at all, which a vault opened
    // at boot needs -- and M7.2: with `metrics` where a provider is.
    let shipping = |vault: &str| {
        on(
            "domain: office.example.com\nnetworks:\n  - name: lan\n    internet: none\n\
             telemetry:\n  to: https://telemetry.office.example.com:4318\n",
            &format!("networks:\n  - network: lan\n{vault}"),
        )
        .expect("parses")
    };
    let shipped = super::world(&shipping("vault:\n  unlock: passphrase\n"));
    assert!(
        shipped
            .lines()
            .any(|line| line == "telemetry\thttps://telemetry.office.example.com:4318\t-"),
        "{shipped}"
    );
    assert_eq!(
        super::world_read(&shipped).map(|read| (read.telemetry, read.metered)),
        Ok((
            Some("https://telemetry.office.example.com:4318".to_owned()),
            false
        ))
    );
    assert_eq!(
        super::world_read("telemetry\thttps://telemetry.example.com\tmetrics\n")
            .map(|read| read.metered),
        Ok(true)
    );
    assert!(matches!(
        super::world_read("telemetry\thttps://telemetry.example.com\tlogs\n"),
        Err(super::Error::Metered { line: 1, .. })
    ));
    // A router whose firewall's sets are filled has their provider
    // (roadmap M7.2): its line says it ships its metrics too.
    let metered = super::world(
        &on(
            "domain: office.example.com\ntelemetry:\n  to: \
             https://telemetry.office.example.com:4318\nnetworks:\n  - name: lan\n    range: \
             192.168.10.0/24\n    vlan: 10\n  - name: external\n    internet: exposed\n",
            "dns:\n  upstream: [9.9.9.9, 149.112.112.112]\nnetworks:\n  - network: lan\n    \
             role: provider\n  - network: external\n    role: consumer\n    address: dhcp\n\
             firewall:\n  routes:\n    - from: lan\n      to: external\nvault:\n  unlock: \
             passphrase\n",
        )
        .expect("parses"),
    );
    assert!(
        metered
            .lines()
            .any(|line| line == "telemetry\thttps://telemetry.office.example.com:4318\tmetrics"),
        "{metered}"
    );
    assert_eq!(
        super::world_read(&metered).map(|read| read.metered),
        Ok(true)
    );
    // A security receiver beside it: a `siem` line after it (M7.55).
    let secured = on(
        "domain: office.example.com\nnetworks:\n  - name: lan\n    internet: none\n\
         telemetry:\n  to: https://telemetry.office.example.com:4318\n  security:\n    to: \
         https://siem.office.example.com:4318\n",
        "networks:\n  - network: lan\nvault:\n  unlock: passphrase\n",
    )
    .expect("parses");
    let secured = super::world(&secured);
    assert!(
        secured.contains(
            "telemetry\thttps://telemetry.office.example.com:4318\t-\n\
             siem\thttps://siem.office.example.com:4318\n"
        ),
        "{secured}"
    );
    assert_eq!(
        super::world_read(&secured).map(|read| (read.telemetry, read.security)),
        Ok((
            Some("https://telemetry.office.example.com:4318".to_owned()),
            Some("https://siem.office.example.com:4318".to_owned())
        ))
    );
    assert_eq!(
        super::world_read(&shipped).map(|read| read.security),
        Ok(None)
    );
    let unshipped = super::world(&shipping(""));
    assert!(!unshipped.contains("telemetry"), "{unshipped}");
    assert_eq!(
        super::world_read(&unshipped).map(|read| read.telemetry),
        Ok(None)
    );
}

#[test]
fn units_stopped_are_a_line_of_their_names_and_their_scripts_alone_or_with_what_requires_them() {
    let stopped = |breaker: crate::expectations::Stopped| Expectation {
        breaker: Breaker::Stopped(breaker),
        ..claim(Check::MachineIdKept)
    };
    assert_eq!(
        super::breakers(&[
            stopped(crate::expectations::Stopped::units(
                ["a.service", "b.socket"],
                Outcome::Stopped
            )),
            stopped(
                crate::expectations::Stopped::units(["agent.service"], Outcome::Otherwise)
                    .alone()
                    .then("rm -f /run/x")
                    .mended_first_by("systemctl start\tssh.service"),
            ),
        ]),
        "area:facet\tstopped\ta.service b.socket\t\t\tstopped\n\
         area:facet\tstopped-alone\tagent.service\trm -f /run/x\tsystemctl start\\tssh.service\t\
         otherwise\n"
    );
}

#[test]
fn the_breakers_are_a_line_for_each_claim_its_module_breaks_as_the_document_shows() {
    let config = crate::recommended::alone("gw01.atomos.yaml", "gw01", "").expect("parses");
    let derived: Vec<_> = crate::expectations::derive(&config)
        .into_iter()
        .filter(|claim| {
            matches!(
                claim.id.as_str(),
                "system:hostname/live" | "system:locale/live" | "memory:zram/swap"
            )
        })
        .collect();
    let documented: Vec<&str> = include_str!("../../../../../docs/boot/testd.md")
        .lines()
        .skip_while(|line| !line.starts_with("system:hostname/live\tcommands\t"))
        .take_while(|line| !line.starts_with("```"))
        .collect();
    assert_eq!(super::breakers(&derived), documented.join("\n") + "\n");
    // A claim broken as its kind is: on no line.
    let file = crate::expectations::derive(&config)
        .into_iter()
        .filter(|claim| claim.id == "system:hostname/file")
        .collect::<Vec<_>>();
    assert_eq!(file[0].breaker, Breaker::OfItsKind);
    assert_eq!(super::breakers(&file), "");
}

/// Verifies: M4.97, M4.283 (a breaker's own refusal is declared in its
/// definition). Technique: partition over the enforcers (`AppArmor`'s
/// profile, a unit's filter). Oracle: docs/boot/testd.md, the breakers
/// file's `refusing` line, read by atomos-test-world's one definition of
/// the refusal.
#[test]
fn a_refusing_breaker_is_its_scripts_and_the_refusal_it_provokes() {
    use atomos_test_world::refusal::Provoked;
    let refusing = |enforcer: &str, wall: &str, object: &str| Expectation {
        breaker: Breaker::Refusing {
            breaks: "deny".to_owned(),
            mends: "allow".to_owned(),
            outcome: Outcome::Otherwise,
            provoked: Provoked::of(enforcer, wall, object).expect("declared"),
        },
        ..claim(Check::NothingRefused)
    };
    assert_eq!(
        super::breakers(&[refusing(
            "apparmor",
            "/usr/sbin/unbound",
            "open /etc/unbound/unbound.conf"
        )]),
        "area:facet\trefusing\tdeny\tallow\totherwise\tapparmor\t/usr/sbin/unbound\t\
         open /etc/unbound/unbound.conf\n"
    );
    assert_eq!(
        super::breakers(&[refusing("seccomp", "errno", "uname")]),
        "area:facet\trefusing\tdeny\tallow\totherwise\tseccomp\terrno\tuname\n"
    );
    assert!(write(&[claim(Check::NothingRefused)]).ends_with("\tnothing-refused\n"));
}

/// Requirement: M4.283, the coordinator's ruling of 2026-12-29 on
/// denialsall's review (finding 2) -- a claim whose probe an enforcer
/// refuses on purpose says the refusal before the claim inside it, as
/// docs/boot/testd.md writes `provoking`. Technique: example. Oracle:
/// docs/boot/testd.md's kinds.
#[test]
fn a_provoking_claim_says_its_refusal_before_the_claim_inside_it() {
    use atomos_test_world::refusal::Provoked;
    assert_eq!(
        write(&[claim(Check::Provoking {
            provoked: Provoked::of("seccomp", "errno", "socket").expect("declared"),
            claim: Box::new(Check::CommandSucceeds {
                argv: Argv::new(["true"]),
            }),
        })]),
        "area:facet\t2\thostname:17:11\tprovoking\tseccomp\terrno\tsocket\tcommand-succeeds\t\
         true\n"
    );
}

/// Requirement: a claim asked once a unit's start is over says the unit
/// and the seconds its start is waited for before the claim inside it --
/// each wait around the next, as docs/boot/testd.md writes `once-started`.
/// Technique: example, one wait and two. Oracle: docs/boot/testd.md's
/// kinds.
#[test]
fn a_claim_asked_once_a_unit_s_start_is_over_says_the_unit_and_its_seconds_first() {
    let inside = Check::CommandSucceeds {
        argv: Argv::new(["true"]),
    };
    let once = |unit: &str, claim: Check| Check::OnceStarted {
        unit: unit.to_owned(),
        within: 200,
        claim: Box::new(claim),
    };
    assert_eq!(
        write(&[claim(once("a.timer", inside.clone()))]),
        "area:facet\t2\thostname:17:11\tonce-started\ta.timer\t200\tcommand-succeeds\ttrue\n"
    );
    assert_eq!(
        write(&[claim(once("a.service", once("b.target", inside)))]),
        "area:facet\t2\thostname:17:11\tonce-started\ta.service\t200\tonce-started\tb.target\t\
         200\tcommand-succeeds\ttrue\n"
    );
}

#[test]
fn the_devices_translated_claim_is_its_kind_alone() {
    // Oracle: docs/boot/testd.md's `devices-translated`, which takes no
    // field: what it asks is the machine's, not the image's.
    assert!(write(&[claim(Check::DevicesTranslated)]).ends_with("\tdevices-translated\n"));
}

#[test]
fn an_attack_and_a_breaker_say_the_voter_they_take_as_the_document_writes_it() {
    // Requirement: decision 0148, amended 2026-12-26 -- what an attack
    // takes is its first field, and a breaker that takes the voter says so
    // after its scripts and its outcome; M3.226 -- every breaker says
    // the outcome its fault makes of its claim after its scripts.
    // Technique: equivalence partitioning over what is taken (the workload
    // alone, the voter), over the breakers that take it and that do not,
    // and over each outcome. Oracle: docs/boot/testd.md's table and its
    // breakers file.
    use atomos_test_answer::Takes;
    for (takes, word) in [(Takes::Workload, "workload"), (Takes::Voter, "voter")] {
        assert!(
            write(&[claim(Check::Attack {
                takes,
                argv: Argv::new(["timeout", "420"]),
            })])
            .ends_with(&format!("\tattack\t{word}\ttimeout\t420\n"))
        );
    }
    let breaking = |breaker: Breaker| {
        super::breakers(&[Expectation {
            breaker,
            ..claim(Check::CommandSucceeds {
                argv: Argv::new(["true".to_owned()]),
            })
        }])
    };
    let (breaks, mends) = (
        "systemctl stop k3s.service".to_owned(),
        "systemctl start k3s.service".to_owned(),
    );
    assert!(
        breaking(Breaker::TakesAVoter(
            crate::expectations::Guarded::Commands {
                breaks: breaks.clone(),
                mends: mends.clone(),
                outcome: Outcome::Otherwise,
            }
        ))
        .ends_with(
            "\tcommands\tsystemctl stop k3s.service\tsystemctl start k3s.service\totherwise\tvoter\n"
        )
    );
    assert!(
        breaking(Breaker::Commands {
            breaks,
            mends,
            outcome: Outcome::Refused,
        })
        .ends_with(
            "\tcommands\tsystemctl stop k3s.service\tsystemctl start k3s.service\trefused\n"
        )
    );
    // Units held stopped take the voter as commands do: the same word
    // after the line.
    assert!(
        breaking(Breaker::TakesAVoter(crate::expectations::Guarded::Stopped(
            crate::expectations::Stopped::units(["k3s.service"], Outcome::Otherwise)
        )))
        .ends_with("\tstopped\tk3s.service\t\t\totherwise\tvoter\n")
    );
}

#[test]
fn the_hardware_seen_is_its_reader_s_unit_and_record() {
    assert!(
        write(&[claim(Check::HardwareSeen {
            unit: "atomos-update-hardware.service".to_owned(),
            record: "/run/atomos-update-hardware/inventory".to_owned(),
        })])
        .ends_with(
            "\thardware-seen\tatomos-update-hardware.service\t\
             /run/atomos-update-hardware/inventory\n"
        )
    );
}

#[test]
fn an_isolation_leak_said_is_its_network_and_then_its_provider_s_address() {
    assert!(
        write(&[claim(Check::IsolationLeakSaid {
            network: "lan".to_owned(),
            provider: "192.168.10.1".to_owned(),
        })])
        .ends_with("\tisolation-leak-said\tlan\t192.168.10.1\n")
    );
}

#[test]
fn a_client_kept_apart_reaching_the_machine_is_its_network_and_then_the_port() {
    assert!(
        write(&[claim(Check::ReachedApart {
            network: "lan".to_owned(),
            port: atomos_port::Port::tcp(22),
        })])
        .ends_with("\treached-apart\tlan\ttcp/22\n")
    );
}

#[test]
fn a_memory_peak_is_its_unit_and_the_most_bytes() {
    assert!(
        write(&[claim(Check::MemoryPeak {
            unit: "k3s.service".to_owned(),
            subgroup: None,
            most: 2 << 30,
        })])
        .ends_with("\tmemory-peak\tk3s.service\t2147483648\n")
    );
    assert!(
        write(&[claim(Check::MemoryPeak {
            unit: "k3s.service".to_owned(),
            subgroup: Some("supervisor".to_owned()),
            most: 2 << 30,
        })])
        .ends_with("\tmemory-peak\tk3s.service\t2147483648\tsupervisor\n")
    );
}

/// Verifies: REQ-OBSERVE-392. Technique: syntax. Oracle: specification,
/// docs/boot/testd.md.
#[test]
fn a_watched_run_is_its_unit_and_the_microseconds() {
    assert!(
        write(&[claim(Check::RunWatched {
            unit: "atomos-desktop.service".to_owned(),
            micros: 10_000_000,
        })])
        .ends_with("\trun-watched\tatomos-desktop.service\t10000000\n")
    );
}

/// Verifies: REQ-BOOT-271. Technique: syntax, partition -- a stand-in
/// placed by two directives, and none. Oracle: specification,
/// docs/boot/testd.md.
#[test]
fn a_slice_s_units_held_are_written_field_by_field_and_the_stand_in_last() {
    let held = |stand_in| {
        write(&[claim(Check::SliceUnitsHold(
            crate::expectations::SliceUnits {
                slice: "workload.slice".to_owned(),
                controller: "cpu".to_owned(),
                property: "CPUWeight".to_owned(),
                value: 100,
                file: "cpu.weight".to_owned(),
                stand_in,
            },
        ))])
    };
    assert!(
        held(Some(crate::expectations::StandIn {
            unit: "atomos-layers-upper.service".to_owned(),
            placement: vec![
                ("Slice".to_owned(), "workload.slice".to_owned()),
                ("CPUWeight".to_owned(), "100".to_owned()),
            ],
        }))
        .ends_with(
            "\tslice-units-hold\tworkload.slice\tcpu\tCPUWeight\t100\tcpu.weight\t\
             atomos-layers-upper.service\tSlice=workload.slice\tCPUWeight=100\n"
        )
    );
    assert!(
        held(None)
            .ends_with("\tslice-units-hold\tworkload.slice\tcpu\tCPUWeight\t100\tcpu.weight\t-\n")
    );
}

/// Technique: syntax. Oracle: specification, docs/boot/testd.md.
#[test]
fn the_pods_tasks_are_the_member_the_group_and_the_division_s_figures_in_order() {
    assert!(
        write(&[claim(Check::PodsTasks {
            member: "node1".to_owned(),
            group: "workload.slice/k3s.service/kubepods".to_owned(),
            pod_parts: 4,
            k3s_parts: 8,
            k3s_alone: 27,
            k3s_per_pod: 13,
            most_pods: 110,
            task_bytes: 573_440,
        })])
        .ends_with(
            "\tpods-tasks\tnode1\tworkload.slice/k3s.service/kubepods\t4\t8\t27\t13\t110\t573440\n"
        )
    );
}

/// Technique: syntax, partition by whom the name is asked of. Oracle:
/// specification, docs/boot/testd.md.
#[test]
fn a_name_asked_here_is_the_resolver_then_the_name_then_its_addresses() {
    use atomos_test_world::claim::{Lookup, Resolver};
    let lookup = |of: Resolver| {
        write(&[claim(Check::ResolvedHere(Lookup {
            name: "gw.lan.office.example.com".to_owned(),
            of,
            among: vec!["192.168.10.1".to_owned(), "192.168.20.1".to_owned()],
        }))])
    };
    assert!(
        lookup(Resolver::Told)
            .ends_with("\tresolved-here\tgw.lan.office.example.com\t192.168.10.1,192.168.20.1\n")
    );
    assert!(
        lookup(Resolver::OverTls {
            address: "192.168.10.1".to_owned(),
            name: "gw.lan.office.example.com".to_owned(),
        })
        .ends_with(
            "\tresolved-over-tls\t192.168.10.1\tgw.lan.office.example.com\tgw.lan.office.\
             example.com\t192.168.10.1,192.168.20.1\n"
        )
    );
}

#[test]
fn a_vlan_s_host_asking_the_port_s_network_is_the_vlan_and_then_the_network() {
    assert!(
        write(&[claim(Check::DhcpAlone {
            from: "voice".to_owned(),
            served: "private".to_owned(),
        })])
        .ends_with("\tdhcp-alone\tvoice\tprivate\n")
    );
}

/// Verifies: REQ-NET-609. Technique: equivalence class, one network.
/// Oracle: docs/boot/testd.md's kind `proxy-untold`, as the daemon reads
/// it.
#[test]
fn a_network_told_of_no_proxy_is_its_name_alone() {
    assert!(
        write(&[claim(Check::ProxyUntold {
            network: "lan".to_owned(),
        })])
        .ends_with("\tproxy-untold\tlan\n")
    );
}

#[test]
fn a_flood_a_forger_and_a_bogon_are_their_networks_and_then_the_port() {
    let port = atomos_port::Port::tcp(443);
    let line = |check: Check| write(&[claim(check)]);
    assert!(
        line(Check::Synproxied {
            network: "uplink".to_owned(),
            port,
            scale: WindowScale::of(7),
            crowd: 20,
        })
        .ends_with("\tsynproxied\tuplink\ttcp/443\t7\t20\n")
    );
    assert!(
        line(Check::WindowScaled {
            network: "uplink".to_owned(),
            port,
            scale: WindowScale::of(7),
        })
        .ends_with("\twindow-scaled\tuplink\ttcp/443\t7\n")
    );
    assert!(
        line(Check::Unspoofed {
            network: "private".to_owned(),
            forged: "uplink".to_owned(),
            port,
        })
        .ends_with("\tunspoofed\tprivate\tuplink\ttcp/443\n")
    );
    assert!(
        line(Check::BogonRefused {
            network: "uplink".to_owned(),
            port,
        })
        .ends_with("\tbogon-refused\tuplink\ttcp/443\n")
    );
    assert!(
        line(Check::Proven {
            network: "uplink".to_owned(),
            port: atomos_port::Port::udp(51820),
        })
        .ends_with("\tproven\tuplink\tudp/51820\n")
    );
    for (flood, written) in [
        (Flood::MadeUp, "made-up"),
        (Flood::SpoofedSource, "spoofed-source"),
        (Flood::DoubleTagged, "double-tagged"),
    ] {
        assert!(
            line(Check::DhcpFloodWithstood {
                network: "lan".to_owned(),
                flood,
            })
            .ends_with(&format!("\tdhcp-flood-withstood\tlan\t{written}\n"))
        );
    }
    assert!(
        line(Check::AnsweredAfar {
            network: "lte".to_owned(),
            port,
        })
        .ends_with("\tanswered-afar\tlte\ttcp/443\n")
    );
}

#[test]
fn the_ingress_program_s_checks_are_their_interface_and_then_what_they_name() {
    let line = |check: Check| write(&[claim(check)]);
    assert!(line(Check::IngressVerdicts).ends_with("\txdp-verdicts\n"));
    assert!(
        line(Check::IngressAttached {
            interface: "lan".to_owned(),
        })
        .ends_with("\txdp-attached\tlan\n")
    );
    assert!(
        line(Check::IngressServed {
            interface: "lan".to_owned(),
        })
        .ends_with("\txdp-served\tlan\n")
    );
    assert!(
        line(Check::IngressLatePort {
            interface: "lan".to_owned(),
            networks: vec!["lan".to_owned(), "voice".to_owned()],
        })
        .ends_with("\txdp-late-port\tlan\tlan\tvoice\n")
    );
    assert!(
        line(Check::IngressVlanRemade {
            interface: "voice".to_owned(),
            remaking: "nmcli".to_owned(),
        })
        .ends_with("\txdp-vlan-remade\tvoice\tnmcli\n")
    );
    assert!(
        line(Check::IngressJudged {
            interface: "guests".to_owned(),
            number: 3,
            vlan: 20,
        })
        .ends_with("\txdp-judged\tguests\t3\t20\n")
    );
    assert!(
        line(Check::IngressUncarried {
            interface: "uplink".to_owned(),
            vlan: 4094,
        })
        .ends_with("\txdp-uncarried\tuplink\t4094\n")
    );
    assert!(line(Check::IngressPrivilegeUnheld).ends_with("\tbpf-unheld\n"));
}

#[test]
fn a_kea_restarted_is_its_interface_and_then_its_commands_escaped() {
    // Technique: equivalence partitioning -- two commands hold a
    // character the wire escapes, so such a field is seen escaped; the
    // restart's network beside after its own, in the order testd reads.
    let line = |check: Check| write(&[claim(check)]);
    assert!(
        line(Check::DhcpRestarted {
            interface: "guests".to_owned(),
            taking_down: "down".to_owned(),
            bringing_up: "up".to_owned(),
            stopping: "stop\tit".to_owned(),
            starting: "start".to_owned(),
            beside: Beside {
                network: "lan".to_owned(),
                address: "192.168.10.1".to_owned(),
                stopping: "stop lan".to_owned(),
                starting: "start\nlan".to_owned(),
            },
        })
        .ends_with(
            "\tdhcp-restarted\tguests\tdown\tup\tstop\\tit\tstart\tlan\t192.168.10.1\tstop \
             lan\tstart\\nlan\n"
        )
    );
}

#[test]
fn a_reflection_is_its_protocol_its_two_networks_and_what_is_announced_or_a_dash() {
    // Technique: equivalence partitioning over what a reflection claim
    // announces -- a port at the announcer's own address, one at a
    // machine's, and nothing. Oracle: the table of kinds in
    // docs/boot/testd.md (`reflected`, `reflected-under-flood`): the
    // protocol, the announcing and the listening network, then each
    // announcement as `<port>` or `<port>@<address>`, `-` for none.
    use super::super::{Announced, Discovery};
    let at = |port, host: Option<&str>| Announced {
        port,
        host: host.map(str::to_owned),
    };
    let tcp = atomos_port::Port::tcp;
    let written = write(&[claim(Check::Reflected {
        protocol: Discovery::Mdns,
        announcer: "dmz".to_owned(),
        listener: "private".to_owned(),
        seen: Some(at(tcp(22), None)),
        unseen: Some(at(tcp(23), None)),
    })]);
    assert!(
        written.ends_with("\treflected\tmdns\tdmz\tprivate\ttcp/22\ttcp/23\n"),
        "{written}"
    );
    let written = write(&[claim(Check::Reflected {
        protocol: Discovery::Mdns,
        announcer: "a".to_owned(),
        listener: "a".to_owned(),
        seen: Some(at(tcp(22), Some("10.0.1.20"))),
        unseen: None,
    })]);
    assert!(
        written.ends_with("\treflected\tmdns\ta\ta\ttcp/22@10.0.1.20\t-\n"),
        "{written}"
    );
    let written = write(&[claim(Check::Reflected {
        protocol: Discovery::Ssdp,
        announcer: "private".to_owned(),
        listener: "dmz".to_owned(),
        seen: None,
        unseen: Some(at(atomos_port::Port::udp(5060), None)),
    })]);
    assert!(
        written.ends_with("\treflected\tssdp\tprivate\tdmz\t-\tudp/5060\n"),
        "{written}"
    );
    let written = write(&[claim(Check::ReflectedUnderFlood {
        announcer: "dmz".to_owned(),
        listener: "private".to_owned(),
        announced: at(tcp(22), None),
    })]);
    assert!(
        written.ends_with("\treflected-under-flood\tdmz\tprivate\ttcp/22\n"),
        "{written}"
    );
}

/// Verifies: STD-SEC-38, M4.9. Technique: example. Oracle: specification.
#[test]
fn a_profile_s_claim_names_the_profile_alone() {
    assert!(
        write(&[claim(Check::ProfileEnforced {
            profile: "atomos-zfs-arc".to_owned(),
        })])
        .ends_with("\tprofile-enforced\tatomos-zfs-arc\n")
    );
}

#[test]
fn a_mount_option_claim_names_the_place_the_file_system_and_the_option() {
    assert!(
        write(&[claim(Check::MountOption {
            point: "/sys/fs/cgroup".to_owned(),
            kind: "cgroup2".to_owned(),
            option: "favordynmods".to_owned(),
        })])
        .ends_with("\tmount-option\t/sys/fs/cgroup\tcgroup2\tfavordynmods\n")
    );
}

/// Verifies: REQ-STORAGE-350. Technique: partition, syntax. Oracle: specification.
/// The machine's table of mounts is written row by row, four fields each,
/// a type or options it leaves open written `-`, as the daemon reads them
/// (docs/boot/testd.md).
#[test]
fn the_machine_s_table_of_mounts_is_written_four_fields_a_row() {
    use atomos_mounts::Reach;

    use super::super::Held;

    const ROWS: &[Held] = &[
        Held {
            place: "/",
            reach: Reach::Beneath,
            kind: Some("autofs"),
            options: &[],
            tried: None,
            why: "a trigger",
        },
        Held {
            place: "/home",
            reach: Reach::At,
            kind: None,
            options: &["nosuid", "nodev"],
            tried: Some("/home"),
            why: "the homes",
        },
    ];
    assert!(
        write(&[claim(Check::MountsHeld {
            rows: ROWS.iter().map(Held::claimed).collect(),
        })])
        .ends_with("\tmounts-held\t/\tbeneath\tautofs\t-\t/home\tat\t-\tnosuid,nodev\n")
    );
    assert!(
        write(&[claim(Check::NothingRaised {
            place: "/var/tmp".to_owned()
        })])
        .ends_with("\tnothing-raised\t/var/tmp\n")
    );
}

#[test]
fn a_disc_claim_names_the_directory_it_is_written_under() {
    assert!(
        write(&[claim(Check::UdfMountedReadOnly {
            directory: "/run".to_owned()
        })])
        .ends_with("\tudf-read-only\t/run\n")
    );
}

#[test]
fn a_forwarded_port_is_its_two_networks_and_then_the_port() {
    let written = write(&[claim(Check::ForwardsPort {
        from: "private".to_owned(),
        to: "external".to_owned(),
        port: atomos_port::Port::tcp(443),
    })]);
    assert!(
        written.ends_with("\tforwards-port\tprivate\texternal\ttcp/443\n"),
        "{written}"
    );
}

#[test]
fn a_tls_server_audited_is_its_network_its_name_where_its_port_and_what_it_speaks() {
    let written = write(&[claim(Check::TlsAudited(crate::expectations::TlsFrom {
        network: "office".to_owned(),
        on: "office".to_owned(),
        name: "gw.office.example.com".to_owned(),
        port: 4460,
        speaks: crate::expectations::Speaks::Nts,
        excepted: false,
    }))]);
    assert!(
        written
            .ends_with("\ttls-audited\toffice\tgw.office.example.com\toffice\t4460\tnts\tstrict\n"),
        "{written}"
    );
    // The resolver over TLS, met with `dot` (Q-634).
    let written = write(&[claim(Check::TlsAudited(crate::expectations::TlsFrom {
        network: "office".to_owned(),
        on: "office".to_owned(),
        name: "gw.office.example.com".to_owned(),
        port: 853,
        speaks: crate::expectations::Speaks::Dot,
        excepted: false,
    }))]);
    assert!(
        written
            .ends_with("\ttls-audited\toffice\tgw.office.example.com\toffice\t853\tdot\tstrict\n"),
        "{written}"
    );
}

#[test]
fn a_crossing_is_its_two_networks_and_then_the_port_where_it_names_one() {
    let written = write(&[
        claim(Check::RoutesFrom {
            from: "private".to_owned(),
            to: "external".to_owned(),
        }),
        claim(Check::DoesNotRouteFrom {
            from: "private".to_owned(),
            to: "external".to_owned(),
            port: Some(atomos_port::Port::tcp(443)),
        }),
    ]);
    let lines: Vec<&str> = written.lines().collect();
    assert!(
        lines[0].ends_with("\troutes\tprivate\texternal"),
        "{written}"
    );
    assert!(
        lines[1].ends_with("\tno-route\tprivate\texternal\ttcp/443"),
        "{written}"
    );
}

#[test]
fn a_log_claim_is_its_directory_and_then_what_it_excuses() {
    let written = write(&[claim(Check::NoLogFiles {
        root: "/var/log".to_owned(),
        excused: vec!["/var/log/journal".to_owned(), "/var/log/wtmp".to_owned()],
    })]);
    assert!(
        written.ends_with("\tno-log-files\t/var/log\t/var/log/journal\t/var/log/wtmp\n"),
        "{written}"
    );
}

/// Requirement: STD-STRUCT-27 -- the claim on what a start wrote carries
/// each path declared beside `/var`. Technique: equivalence partitioning
/// -- paths declared and none. Oracle: docs/boot/testd.md's line of the
/// kind.
#[test]
fn a_claim_on_what_the_start_wrote_is_each_path_declared() {
    let written = write(&[claim(Check::WritesDeclared {
        declared: vec!["/etc/machine-id".to_owned(), "/etc/hosts".to_owned()],
    })]);
    assert!(
        written.ends_with("\twrites-declared\t/etc/machine-id\t/etc/hosts\n"),
        "{written}"
    );
    let written = write(&[claim(Check::WritesDeclared {
        declared: Vec::new(),
    })]);
    assert!(written.ends_with("\twrites-declared\n"), "{written}");
}

// Requirement: the claims of the machine's sockets are written as the
// daemon reads them -- each tunnel and its port, each served network
// and its TCP ports apart by commas, `-` for none (docs/boot/testd.md,
// `sockets-attributed`, `listeners-declared`). Technique: partition (a
// network with ports, one with none). Oracle: the specification's
// field layout.
#[test]
fn the_sockets_claims_are_their_tunnels_and_networks_with_their_ports() {
    let written = write(&[claim(Check::SocketsAttributed {
        tunnels: vec![("wireguard/vpn".to_owned(), 51820)],
    })]);
    assert!(
        written.ends_with("\tsockets-attributed\twireguard/vpn\t51820\n"),
        "{written}"
    );
    let written = write(&[claim(Check::ListenersDeclared {
        networks: vec![
            ("lan".to_owned(), NetworkRole::Provider, vec![22, 53]),
            ("guests".to_owned(), NetworkRole::Provider, Vec::new()),
            ("uplink".to_owned(), NetworkRole::Consumer, vec![8443]),
        ],
    })]);
    assert!(
        written.ends_with(
            "\tlisteners-declared\tlan\tprovider\t22,53\tguests\tprovider\t-\tuplink\tconsumer\t8443\n"
        ),
        "{written}"
    );
}

/// Verifies: REQ-SERVICES-35, REQ-SERVICES-36, REQ-SERVICES-37. Technique:
/// partition. Oracle: specification. The claims of a unit's run are written
/// as the daemon reads them (docs/boot/testd.md, `unit-active`,
/// `unit-inactive`, `unit-steady`, `unit-listens`): the unit; and for
/// `unit-listens` the port as its transport and number, and the entry of
/// `speaks` it follows from, as the file writes it.
#[test]
fn the_claims_of_a_unit_s_run_are_its_unit_and_where_it_is_to_listen() {
    let unit = || "greeter.service".to_owned();
    let written = write(&[claim(Check::UnitActive { unit: unit() })]);
    assert!(
        written.ends_with("\tunit-active\tgreeter.service\n"),
        "{written}"
    );
    let written = write(&[claim(Check::UnitInactive { unit: unit() })]);
    assert!(
        written.ends_with("\tunit-inactive\tgreeter.service\n"),
        "{written}"
    );
    let written = write(&[claim(Check::UnitSteady { unit: unit() })]);
    assert!(
        written.ends_with("\tunit-steady\tgreeter.service\n"),
        "{written}"
    );
    let written = write(&[claim(Check::UnitListens {
        unit: unit(),
        port: atomos_port::Port::udp(5683),
        declared: "coap".to_owned(),
    })]);
    assert!(
        written.ends_with("\tunit-listens\tgreeter.service\tudp/5683\tcoap\n"),
        "{written}"
    );
}

#[test]
fn the_three_characters_that_would_break_a_line_are_escaped() {
    let written = write(&[claim(Check::FileEquals {
        path: "/etc/x".to_owned(),
        content: "a\tb\nc\\d".to_owned(),
    })]);
    assert!(
        written.ends_with("file-equals\t/etc/x\ta\\tb\\nc\\\\d\n"),
        "{written}"
    );
    assert_eq!(written.matches('\n').count(), 1, "still one line");
    assert_eq!(written.matches('\t').count(), 5, "still five separators");
}

#[test]
fn a_locked_password_is_asked_by_the_account_s_name() {
    let written = write(&[claim(Check::PasswordLocked {
        account: "root".to_owned(),
    })]);
    assert!(written.ends_with("password-locked\troot\n"), "{written}");
}

/// Verifies: R9.5. Technique: partition. Oracle: specification.
#[test]
fn a_catalogue_s_messages_are_written_three_fields_each() {
    // docs/boot/testd.md's `translated` row: the domain, the release,
    // the locale, then each message's context or `-`, the message and
    // its translation's digest.
    let written = write(&[claim(Check::Translated {
        domain: "gtk40".to_owned(),
        release: "GTK 4.18.6".to_owned(),
        locale: "de_DE.UTF-8".to_owned(),
        messages: vec![
            crate::expectations::Translated {
                context: None,
                identifier: "Pick a File".to_owned(),
                sha256: "aa".to_owned(),
            },
            crate::expectations::Translated {
                context: Some("keyboard label".to_owned()),
                identifier: "Ctrl".to_owned(),
                sha256: "bb".to_owned(),
            },
        ],
    })]);
    assert!(
        written.ends_with(
            "translated\tgtk40\tGTK 4.18.6\tde_DE.UTF-8\t-\tPick a File\taa\tkeyboard \
             label\tCtrl\tbb\n"
        ),
        "{written}"
    );
}

/// Verifies: M4.332. Technique: example. Oracle: specification.
#[test]
fn the_memory_overwrite_request_is_written_by_its_kind_alone() {
    let written = write(&[claim(Check::MemoryOverwriteRequested)]);
    assert!(
        written.ends_with("\tmemory-overwrite-requested\n"),
        "{written}"
    );
}

#[test]
fn an_absence_and_a_missing_family_are_asked_by_the_path_and_the_number() {
    // Bluetooth's, which no atomos machine has (decision 0406).
    let written = write(&[
        claim(Check::PathAbsent {
            path: "/sys/class/bluetooth".to_owned(),
        }),
        claim(Check::AddressFamilyUnsupported { family: 31 }),
    ]);
    assert!(
        written.contains("\tpath-absent\t/sys/class/bluetooth\n"),
        "{written}"
    );
    assert!(
        written.ends_with("\taddress-family-unsupported\t31\n"),
        "{written}"
    );
}

#[test]
fn a_mode_is_written_the_way_it_is_read() {
    let written = write(&[claim(Check::FileMode {
        path: "/etc/shadow".to_owned(),
        bits: 0o640,
    })]);
    assert!(
        written.ends_with("file-mode\t/etc/shadow\t640\n"),
        "{written}"
    );
}

/// A declaration of a machine that answers on no port, asks names over
/// TLS and provides no link.
fn declaring_nothing() -> atomos_test_world::claim::wires::Declared {
    atomos_test_world::claim::wires::Declared {
        answers: Vec::new(),
        names: atomos_test_world::claim::wires::NamesAsked::OverTls,
        provides: Vec::new(),
    }
}

/// One of every kind that is a setting the machine's kernel holds.
fn of_its_settings() -> Vec<Check> {
    vec![
        Check::KernelSetting {
            name: String::new(),
            value: String::new(),
            held: true,
        },
        Check::KernelSetting {
            name: String::new(),
            value: String::new(),
            held: false,
        },
    ]
}

/// One of every kind that asks what the machine lacks: a path, an address
/// family.
fn of_what_it_lacks() -> Vec<Check> {
    vec![
        Check::PathAbsent {
            path: String::new(),
        },
        Check::AddressFamilyUnsupported { family: 0 },
    ]
}

/// One of every kind that is about the machine itself.
fn of_the_machine() -> Vec<Check> {
    vec![
        Check::FileEquals {
            path: String::new(),
            content: String::new(),
        },
        Check::FileContains {
            path: String::new(),
            needle: String::new(),
        },
        Check::SymlinkTargetEndsWith {
            path: String::new(),
            suffix: String::new(),
        },
        Check::FileMode {
            path: String::new(),
            bits: 0,
        },
        Check::FileOwner {
            path: String::new(),
            owner: String::new(),
        },
        Check::FileGroup {
            path: String::new(),
            group: String::new(),
        },
        Check::PasswordLocked {
            account: String::new(),
        },
        Check::MemoryOverwriteRequested,
        Check::NoPrivateKeyMaterial {
            root: String::new(),
            own: Vec::new(),
        },
        Check::NoLogFiles {
            root: String::new(),
            excused: Vec::new(),
        },
        Check::WritesDeclared {
            declared: Vec::new(),
        },
        Check::SocketsAttributed {
            tunnels: Vec::new(),
        },
        Check::ListenersDeclared {
            networks: Vec::new(),
        },
        Check::MachineIdKept,
        Check::DevicesTranslated,
        Check::UdfMountedReadOnly {
            directory: String::new(),
        },
        Check::HardwareSeen {
            unit: String::new(),
            record: String::new(),
        },
        Check::PoolServiceRuns {
            pool: String::new(),
            service: String::new(),
        },
        Check::MemoryPeak {
            unit: String::new(),
            subgroup: None,
            most: 0,
        },
        Check::RunWatched {
            unit: String::new(),
            micros: 0,
        },
        Check::WiresEncrypted(declaring_nothing()),
        Check::Apart {
            network: String::new(),
        },
        Check::PathIs {
            path: String::new(),
            kind: PathKind::Anything,
        },
        Check::TimeZoneIs {
            zone: String::new(),
        },
        Check::ConsoleKeymapIs {
            layout: String::new(),
        },
    ]
}

/// One of every kind that wraps another claim.
fn around_a_claim() -> Vec<Check> {
    vec![
        Check::unbuilt(
            String::new(),
            Check::PathIs {
                path: String::new(),
                kind: PathKind::Anything,
            },
        ),
        Check::Provoking {
            provoked: atomos_test_world::refusal::Provoked::of("seccomp", "errno", "socket")
                .expect("declared"),
            claim: Box::new(Check::CommandSucceeds {
                argv: Argv::new(["true".to_owned()]),
            }),
        },
        Check::OnceStarted {
            unit: String::new(),
            within: 0,
            claim: Box::new(Check::CommandSucceeds {
                argv: Argv::from(["true"]),
            }),
        },
    ]
}

/// One of every kind that asks a name as a program of the machine asks it.
fn of_its_resolvers() -> Vec<Check> {
    let lookup = |of: atomos_test_world::claim::Resolver| {
        Check::ResolvedHere(atomos_test_world::claim::Lookup {
            name: String::new(),
            of,
            among: Vec::new(),
        })
    };
    vec![
        lookup(atomos_test_world::claim::Resolver::Told),
        lookup(atomos_test_world::claim::Resolver::OverTls {
            address: String::new(),
            name: String::new(),
        }),
    ]
}

/// One of every kind that is about the units systemd runs and the
/// control groups it places them in.
fn of_its_units() -> Vec<Check> {
    vec![Check::SliceUnitsHold(crate::expectations::SliceUnits {
        slice: String::new(),
        controller: String::new(),
        property: String::new(),
        value: 0,
        file: String::new(),
        stand_in: None,
    })]
}

/// One of every kind that is about the cluster the machine is a member
/// of.
fn of_its_cluster() -> Vec<Check> {
    vec![Check::PodsTasks {
        member: String::new(),
        group: String::new(),
        pod_parts: 0,
        k3s_parts: 0,
        k3s_alone: 0,
        k3s_per_pod: 0,
        most_pods: 0,
        task_bytes: 0,
    }]
}

/// One of every kind that is about the machine's ports and what it
/// serves on them.
fn at_its_ports() -> Vec<Check> {
    vec![
        Check::IngressVerdicts,
        Check::IngressAttached {
            interface: String::new(),
        },
        Check::IngressServed {
            interface: String::new(),
        },
        Check::DhcpRestarted {
            interface: String::new(),
            taking_down: String::new(),
            bringing_up: String::new(),
            stopping: String::new(),
            starting: String::new(),
            beside: Beside {
                network: String::new(),
                address: String::new(),
                stopping: String::new(),
                starting: String::new(),
            },
        },
        Check::IngressLatePort {
            interface: String::new(),
            networks: Vec::new(),
        },
        Check::IngressVlanRemade {
            interface: String::new(),
            remaking: String::new(),
        },
        Check::IngressJudged {
            interface: String::new(),
            number: 0,
            vlan: 0,
        },
        Check::IngressUncarried {
            interface: String::new(),
            vlan: 0,
        },
        Check::IngressPrivilegeUnheld,
    ]
}

/// One of every kind that is a command the machine runs, and what it
/// said or how it ended.
fn asked_of_a_command() -> Vec<Check> {
    vec![
        Check::CommandOutputContains {
            argv: Argv::from(["true"]),
            needle: String::new(),
        },
        Check::CommandOutputExcludes {
            argv: Argv::from(["true"]),
            needle: String::new(),
        },
        Check::CommandSucceeds {
            argv: Argv::from(["true"]),
        },
        Check::Attack {
            takes: atomos_test_answer::Takes::Workload,
            argv: Argv::from(["true"]),
        },
        Check::CommandRefused {
            argv: Argv::from(["true"]),
            needle: String::new(),
        },
        Check::NothingRefused,
        Check::ProfileEnforced {
            profile: String::new(),
        },
        Check::WriteXorExecuteHeld(Vec::new()),
        Check::AnswersAnew {
            name: String::new(),
            answer: String::new(),
        },
    ]
}

/// One of every kind that is about a desktop session's machine.
fn of_the_desktop() -> Vec<Check> {
    vec![
        Check::DefaultApplication {
            media_type: String::new(),
            entry: None,
        },
        Check::ManualPage {
            path: String::new(),
        },
        Check::Translated {
            domain: String::new(),
            release: String::new(),
            locale: String::new(),
            messages: Vec::new(),
        },
        Check::FontScripts {
            directory: String::new(),
        },
    ]
}

/// One of every kind that meets a server of its from outside, as a
/// client does.
fn met_from_outside() -> Vec<Check> {
    vec![
        Check::NtsServed {
            network: String::new(),
            name: String::new(),
            port: 4460,
        },
        Check::TlsAudited(crate::expectations::TlsFrom {
            network: String::new(),
            on: String::new(),
            name: String::new(),
            port: 4460,
            speaks: crate::expectations::Speaks::Nts,
            excepted: true,
        }),
        Check::Latency {
            network: String::new(),
            on: String::new(),
            port: atomos_port::Port::tcp(22),
            within: 5,
            answered: true,
        },
        Check::Latency {
            network: String::new(),
            on: String::new(),
            port: atomos_port::Port::tcp(22),
            within: 5,
            answered: false,
        },
        Check::Synproxied {
            network: String::new(),
            port: atomos_port::Port::tcp(443),
            scale: WindowScale::of(7),
            crowd: 20,
        },
        Check::WindowScaled {
            network: String::new(),
            port: atomos_port::Port::tcp(443),
            scale: WindowScale::of(7),
        },
        Check::Unspoofed {
            network: String::new(),
            forged: String::new(),
            port: atomos_port::Port::tcp(53),
        },
        Check::DhcpFloodWithstood {
            network: String::new(),
            flood: Flood::MadeUp,
        },
        Check::DhcpAlone {
            from: String::new(),
            served: String::new(),
        },
        Check::ProxyUntold {
            network: String::new(),
        },
        Check::BogonRefused {
            network: String::new(),
            port: atomos_port::Port::tcp(443),
        },
        Check::Proven {
            network: String::new(),
            port: atomos_port::Port::tcp(22),
        },
        Check::AnsweredAfar {
            network: String::new(),
            port: atomos_port::Port::tcp(22),
        },
        Check::Reflected {
            protocol: crate::expectations::Discovery::Mdns,
            announcer: String::new(),
            listener: String::new(),
            seen: None,
            unseen: None,
        },
        Check::ReflectedUnderFlood {
            announcer: String::new(),
            listener: String::new(),
            announced: crate::expectations::Announced {
                port: atomos_port::Port::tcp(22),
                host: None,
            },
        },
    ]
}

/// One of every kind that is about the networks around it.
fn around_it() -> Vec<Check> {
    vec![
        Check::PortReachableFrom {
            network: String::new(),
            on: String::new(),
            port: atomos_port::Port::tcp(1),
        },
        Check::PortNotReachableFrom {
            network: String::new(),
            on: String::new(),
            port: atomos_port::Port::tcp(1),
        },
        Check::EchoAnswered {
            network: String::new(),
            answered: true,
        },
        Check::EchoAnswered {
            network: String::new(),
            answered: false,
        },
        Check::RoutesFrom {
            from: String::new(),
            to: String::new(),
        },
        Check::ForwardsPort {
            from: String::new(),
            to: String::new(),
            port: atomos_port::Port::tcp(1),
        },
        Check::DoesNotRouteFrom {
            from: String::new(),
            to: String::new(),
            port: None,
        },
        Check::SshAudited {
            network: String::new(),
            on: String::new(),
        },
        Check::SshIdentified {
            network: String::new(),
            on: String::new(),
        },
        Check::JoinedAs {
            network: String::new(),
            peer: String::new(),
            out: false,
        },
        Check::JoinedAs {
            network: String::new(),
            peer: String::new(),
            out: true,
        },
        Check::Kept {
            domain: String::new(),
        },
        Check::LogsIn {
            network: String::new(),
            account: String::new(),
        },
        Check::Greets {
            network: String::new(),
            account: String::new(),
            greeting: String::new(),
        },
        Check::AnswersFor {
            network: String::new(),
            address: String::new(),
            answered: true,
        },
        Check::AnswersFor {
            network: String::new(),
            address: String::new(),
            answered: false,
        },
        Check::ReachedApart {
            network: String::new(),
            port: atomos_port::Port::tcp(1),
        },
        Check::IsolationLeakSaid {
            network: String::new(),
            provider: String::new(),
        },
        Check::NamesReloaded {
            network: String::new(),
            name: String::new(),
            asking: String::new(),
        },
    ]
}

/// One of every kind that is about what is beside it: files from their
/// source, what the build made, the clock.
fn beside_it() -> Vec<Check> {
    vec![
        Check::FileMatchesSource {
            path: String::new(),
            source: String::new(),
        },
        Check::FileModeFromSource {
            path: String::new(),
            source: String::new(),
        },
        Check::TreeMatchesSource {
            path: String::new(),
            source: String::new(),
            dot_files: true,
        },
        Check::ArtefactExists {
            kind: String::new(),
        },
        Check::ClockAnswers {
            address: String::new(),
        },
    ]
}

/// One of every kind only the operator's tests ask (Q-186).
fn asked_by_the_operator() -> Vec<Check> {
    let asked = |answered: bool| crate::expectations::NameFrom {
        network: String::new(),
        on: String::new(),
        name: String::new(),
        address: None,
        dnssec: false,
        answered,
        at: None,
    };
    let page = |answered: bool| crate::expectations::PageFrom {
        network: String::new(),
        on: String::new(),
        url: String::new(),
        method: "GET".to_owned(),
        body: None,
        status: 200,
        holds: crate::expectations::Holding::Status,
        seconds: 10,
        answered,
    };
    [true, false]
        .into_iter()
        .flat_map(|answered| {
            [
                Check::Echoed {
                    from: String::new(),
                    to: String::new(),
                    answered,
                },
                Check::Resolves(asked(answered)),
                Check::Page(page(answered)),
                Check::Page(crate::expectations::PageFrom {
                    holds: crate::expectations::Holding::Node {
                        path: "$".to_owned(),
                        value: None,
                    },
                    ..page(answered)
                }),
                Check::Logged(crate::expectations::LoggedBy {
                    unit: String::new(),
                    contains: None,
                    message_id: None,
                    severity: None,
                    logged: answered,
                }),
                Check::Certified(crate::expectations::CertFrom {
                    network: String::new(),
                    on: String::new(),
                    name: String::new(),
                    port: 443,
                    valid_for: None,
                    answered,
                }),
                Check::Clocked {
                    network: String::new(),
                    on: String::new(),
                    answered,
                },
                Check::Leased {
                    network: String::new(),
                    within: String::new(),
                    answered,
                },
                Check::NameRefused {
                    network: String::new(),
                    name: String::new(),
                    asking: String::new(),
                    holder: answered.then(String::new),
                },
                Check::Exposed {
                    network: String::new(),
                    on: String::new(),
                    ports: Vec::new(),
                    answered,
                },
                Check::Encrypted {
                    network: String::new(),
                    on: String::new(),
                    port: atomos_port::Port::tcp(443),
                    answered,
                },
                Check::Audited {
                    network: String::new(),
                    on: String::new(),
                    target: String::new(),
                    answered,
                },
            ]
        })
        .collect()
}

#[test]
fn every_kind_has_a_name_and_they_are_all_different() {
    // The enumeration is exhaustive in the claim's writer, so what is left
    // to check is that two kinds did not end up with one name -- which
    // would make the daemon read one claim as another.
    let kinds: Vec<Check> = of_the_machine()
        .into_iter()
        .chain(around_a_claim())
        .chain(of_its_settings())
        .chain(of_what_it_lacks())
        .chain(of_its_cluster())
        .chain(of_its_units())
        .chain(of_its_resolvers())
        .chain(asked_of_a_command())
        .chain(at_its_ports())
        .chain(of_the_desktop())
        .chain(around_it())
        .chain(beside_it())
        .chain(met_from_outside())
        .chain(asked_by_the_operator())
        .collect();
    let mut names: Vec<String> = kinds.iter().map(|check| check.word().to_owned()).collect();
    let seen = names.len();
    names.sort();
    names.dedup();
    assert_eq!(names.len(), seen, "two kinds share a name: {names:?}");
}

#[test]
fn a_link_s_claim_says_its_layer_and_its_addresses() {
    let line = |check: Check| write(&[claim(check)]);
    // Oracle: docs/boot/testd.md's row of `link-held`.
    for (layer, address, written) in [
        (
            LinkLayer::Carrier,
            Addressed::Global,
            "\tlink-held\tlan\tcarrier\tglobal\n",
        ),
        (
            LinkLayer::Session,
            Addressed::Nothing,
            "\tlink-held\tlan\tsession\tnone\n",
        ),
        (
            LinkLayer::Carrier,
            Addressed::Exactly("10.0.0.1/24".to_owned()),
            "\tlink-held\tlan\tcarrier\t10.0.0.1/24\n",
        ),
    ] {
        let check = Check::LinkHeld {
            interface: "lan".to_owned(),
            layer,
            address,
        };
        assert!(line(check).ends_with(written), "{written}");
    }
}

#[test]
fn a_share_of_the_memory_says_what_it_measures_and_its_bounds() {
    // Oracle: docs/boot/testd.md's row of `memory-share`.
    let line = |check: Check| write(&[claim(check)]);
    assert!(
        line(Check::MemoryShare {
            of: Shared::File("/sys/block/zram0/disksize".to_owned()),
            least: 49,
            most: 51,
        })
        .ends_with("\tmemory-share\t/sys/block/zram0/disksize\t49\t51\n")
    );
    assert!(
        line(Check::MemoryShare {
            of: Shared::Upper,
            least: 49,
            most: 50,
        })
        .ends_with("\tmemory-share\tupper\t49\t50\n")
    );
}

#[test]
fn a_network_no_kea_serves_is_written_by_its_interface() {
    // Oracle: docs/boot/testd.md's row of `kea-serves-not`.
    assert!(
        write(&[claim(Check::KeaServesNot {
            interface: "external".to_owned(),
        })])
        .ends_with("\tkea-serves-not\texternal\n")
    );
}

#[test]
fn a_time_source_s_answering_is_written_with_its_name() {
    // Oracle: docs/boot/testd.md's row of `time-source-answers`.
    assert!(
        write(&[claim(Check::TimeSourceAnswers {
            name: "gw.home.arpa".to_owned(),
        })])
        .ends_with("\ttime-source-answers\tgw.home.arpa\n")
    );
}

#[test]
fn what_sshd_is_to_read_is_written_a_keyword_and_its_value_at_a_time() {
    // Oracle: docs/boot/testd.md's row of `sshd-reads`.
    assert!(
        write(&[claim(Check::SshdReads {
            read: vec![
                ("hostkey".to_owned(), "/run/a/key".to_owned()),
                ("hostkeyagent".to_owned(), "/run/a/socket".to_owned()),
            ],
        })])
        .ends_with("\tsshd-reads\thostkey\t/run/a/key\thostkeyagent\t/run/a/socket\n")
    );
}

#[test]
fn a_fully_qualified_name_is_written_with_whose_name_it_is() {
    // Oracle: docs/boot/testd.md's row of `fully-named`.
    let line = |name: MachineName| {
        write(&[claim(Check::FullyNamed {
            name,
            domain: "office.example.com".to_owned(),
        })])
    };
    assert!(
        line(MachineName::Host("gw01".to_owned()))
            .ends_with("\tfully-named\thost\tgw01\toffice.example.com\n")
    );
    assert!(
        line(MachineName::Device("kiosk".to_owned()))
            .ends_with("\tfully-named\tdevice\tkiosk\toffice.example.com\n")
    );
}

#[test]
fn a_unit_s_capabilities_are_written_as_the_kernel_writes_a_set() {
    // Oracle: proc(5)'s `CapEff:` and the others, sixteen hexadecimal
    // digits; docs/boot/testd.md's row of `capabilities`.
    let line = |check: Check| write(&[claim(check)]);
    assert!(
        line(Check::UnitCapabilities {
            unit: "atomos-time-steer.service".to_owned(),
            held: 1 << 25,
        })
        .ends_with("\tcapabilities\tatomos-time-steer.service\t0000000002000000\n")
    );
    assert!(
        line(Check::UnitCapabilities {
            unit: "x.service".to_owned(),
            held: 0,
        })
        .ends_with("\tcapabilities\tx.service\t0000000000000000\n")
    );
}
