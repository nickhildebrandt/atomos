// SPDX-License-Identifier: Apache-2.0

//! A cable between two of the project's machines (roadmap M5.123): each
//! end carrying its half and the cable's key, no other machine either, and
//! every declaration that cannot be wired refused at its line.

use atomos_config::error::{Error, Location};
use atomos_config::project::{CableEnd, CablePeer};
use atomos_config::schema::secret_floor::SecretField;
use proptest::prelude::*;

use super::{contradicted, refused};

/// A router running `lan` and `guests`, two servers and a class of desks;
/// `cables` written after the machines.
fn cabled_office(cables: &str) -> String {
    format!(
        "\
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
  - name: guests
    range: 192.168.20.0/24
    vlan: 20
    dhcp: 192.168.20.100-192.168.20.200
  - name: vpn
    range: 10.99.0.0/24
    vlan: 99
    wireguard:
      peers:
        - name: phone
          address: 10.99.0.5
          key: 4f3VmSVLkb1kn5yzKmZB5WFi9vvvAN1ZTNe3hwrv/Ck=
machines:
  - name: gw
    instances: one
  - name: files
    instances: one
  - name: print
    instances: one
  - name: desk
    instances: many
{cables}"
    )
}

/// The router of [`cabled_office`].
const CABLED_ROUTER: &str = "\
networks:
  - network: uplink
    role: consumer
  - network: lan
    role: provider
  - network: guests
    role: provider
  - network: vpn
    role: provider
dns:
  upstream: [9.9.9.9, 149.112.112.112]
vault:
  unlock: passphrase
";

/// A server of [`cabled_office`] on `lan` and `guests`, with a vault.
const CABLED_FILES: &str = "\
networks:
  - network: lan
    role: consumer
  - network: guests
    role: consumer
vault:
  unlock: passphrase
";

/// A server of [`cabled_office`] on `lan` alone, at no cable's end: no
/// secret of it is in a vault, and it has none.
const CABLED_PRINT: &str = "networks:\n  - network: lan\n    role: consumer\n";

/// Every machine of [`cabled_office`] with `cables`, the router's and the
/// servers' files as given.
fn cabled(
    cables: &str,
    (router, files, print): (&str, &str, &str),
) -> Result<Vec<atomos_config::schema::Config>, Error> {
    atomos_config::recommended::by_name(
        &cabled_office(cables),
        &[
            ("gw", router),
            ("files", files),
            ("print", print),
            ("desk", "networks:\n  - network: lan\n    role: consumer\n"),
        ],
    )
}

/// [`cabled`] with the router's and the servers' files as written above.
fn cabled_as_written(cables: &str) -> Result<Vec<atomos_config::schema::Config>, Error> {
    cabled(cables, (CABLED_ROUTER, CABLED_FILES, CABLED_PRINT))
}

/// The line and column `needle` begins at in `text`, the `occurrence`-th
/// time from one, as the reader counts them.
fn place_of(text: &str, needle: &str, occurrence: usize) -> Location {
    let (index, _) = text
        .match_indices(needle)
        .nth(occurrence - 1)
        .unwrap_or_else(|| panic!("{needle:?} is in the text {occurrence} times"));
    let before = &text[..index];
    let line = before.matches('\n').count() + 1;
    let column = index - before.rfind('\n').map_or(0, |newline| newline + 1) + 1;
    Location {
        line: u64::try_from(line).expect("a line number"),
        column: u64::try_from(column).expect("a column"),
    }
}

/// The two-field refusal `result` is: where it is, its field, its problem.
fn invalid_at<T: std::fmt::Debug>(result: Result<T, Error>) -> (Location, String, String) {
    let invalid = refused(result);
    (invalid.location, invalid.field, invalid.problem)
}

const GW_FILES: &str =
    "cables:\n  - name: gw-files\n    between: [gw, files]\n    networks: [lan, guests]\n";

/// Verifies: REQ-CRYPTO-137. Technique: partition (an end, the other end,
/// a machine at neither). Oracle: specification (the brief's item 3: a
/// key per cable, given to its two machines alone).
#[test]
fn each_end_of_a_cable_carries_its_half_and_its_key_and_no_other_machine_does() {
    let source = cabled_office(GW_FILES);
    let machines = cabled_as_written(GW_FILES).expect("the office assembles");
    let entered = place_of(&source, "gw-files", 1);
    assert_eq!(
        machines[0].cables,
        [CableEnd {
            name: "gw-files".to_owned(),
            entered,
            entry: "macsec_gw-files".to_owned(),
            networks: vec!["lan".to_owned(), "guests".to_owned()],
            carried: place_of(&source, "[lan, guests]", 1),
            peer: CablePeer {
                name: "files".to_owned(),
                named: place_of(&source, "files]", 1),
            },
        }]
    );
    assert_eq!(
        machines[1].cables,
        [CableEnd {
            name: "gw-files".to_owned(),
            entered,
            entry: "macsec_gw-files".to_owned(),
            networks: vec!["lan".to_owned(), "guests".to_owned()],
            carried: place_of(&source, "[lan, guests]", 1),
            peer: CablePeer {
                name: "gw".to_owned(),
                named: place_of(&source, "gw, files", 1),
            },
        }]
    );
    let carries = |machine: &atomos_config::schema::Config| {
        machine
            .references()
            .iter()
            .filter(|reference| reference.entry == "macsec_gw-files")
            .map(|reference| (reference.field, reference.at))
            .collect::<Vec<_>>()
    };
    // Each end's vault carries the key, said of the cable's name in the
    // project file; the third machine's and the class's carry nothing of it.
    let both_ends = [(SecretField::CablesName, entered)];
    assert_eq!(carries(&machines[0]), both_ends);
    assert_eq!(carries(&machines[1]), both_ends);
    // The key's name is kept beside the project's keys under the cable's
    // name, one file for both ends.
    assert_eq!(
        CableEnd::public_file(&machines[0].cables[0].name),
        "macsec-gw-files.ckn"
    );
    assert!(machines[2].cables.is_empty() && carries(&machines[2]).is_empty());
    assert!(machines[3].cables.is_empty() && carries(&machines[3]).is_empty());
    // The vault each end carries holds it, a claim of the project file's
    // line (`vault:holds`).
    let claims = atomos_config::expectations::derive(&machines[1]);
    let held = claims
        .iter()
        .find(|claim| claim.id == "vault:holds/macsec_gw-files")
        .expect("the key's claim");
    assert_eq!(
        (held.origin.file(), held.origin.field(), held.origin.line()),
        (
            format!("{}: ", atomos_config::project::FILE),
            "cables.name",
            Some(entered.line)
        )
    );
}

/// Verifies: REQ-NET-507. Technique: partition over `between` (not two,
/// a machine the project lacks, a class, a pair, one machine twice).
/// Oracle: specification (a cable joins one socket of each of two single
/// machines of the project).
#[test]
fn a_cable_not_between_two_single_machines_of_the_project_is_refused_at_its_end() {
    for (between, needle, occurrence, problem) in [
        ("[gw]", "[gw]", 1, "a cable that is not between two"),
        (
            "[gw, files, print]",
            "[gw, files, print]",
            1,
            "a cable that is not between two",
        ),
        (
            "[gw, scanner]",
            "scanner",
            1,
            "a machine the project does not have",
        ),
        (
            "[gw, desk]",
            "desk]",
            1,
            "a class or a router pair at the end of a cable",
        ),
        ("[gw, gw]", "gw]", 1, "a machine cabled to itself"),
    ] {
        let cables =
            format!("cables:\n  - name: wire\n    between: {between}\n    networks: [lan]\n");
        let source = cabled_office(&cables);
        let (location, field, said) = invalid_at(cabled_as_written(&cables));
        assert_eq!(
            (location, field.as_str(), said.as_str()),
            (
                place_of(&source, needle, occurrence),
                "cables.between",
                problem
            ),
            "{between}"
        );
    }
}

/// Verifies: REQ-NET-507. Technique: partition. Oracle: specification
/// (decision 0128: a router pair is two machines, each with sockets of its
/// own).
#[test]
fn a_router_pair_at_the_end_of_a_cable_is_refused_at_its_name() {
    let source = "\
name: office
domain: office.example.com
sites:
  - name: berlin
    timezone: Europe/Berlin
networks:
  - name: lan
    range: 192.168.10.0/24
    vlan: 10
machines:
  - name: edge
    instances: pair
  - name: files
    instances: one
cables:
  - name: wire
    between: [files, edge]
    networks: [lan]
";
    let invalid = refused(atomos_config::project::read(
        atomos_config::project::FILE,
        source,
    ));
    assert_eq!(
        (
            invalid.location,
            invalid.field.as_str(),
            invalid.problem.as_str()
        ),
        (
            place_of(source, "edge]", 1),
            "cables.between",
            "a class or a router pair at the end of a cable"
        )
    );
    assert!(
        invalid.found.contains("`instances: pair`"),
        "{}",
        invalid.found
    );
}

/// Verifies: REQ-NET-507. Technique: partition over `networks` (none, a
/// network the project lacks, one twice, a tunnel's, a wireless one).
/// Oracle: specification (a cable carries networks of the project that
/// are on a wire).
#[test]
fn a_cable_s_networks_that_no_wire_carries_are_refused_at_their_line() {
    let wireless = "  - name: air\n    internet: outbound\n    wifi:\n      ssid: OfficeAir\n      \
                    passphrase: vault:office-air\n";
    for (networks, needle, occurrence, problem) in [
        ("[]", "[]", 1, "a cable that carries no network"),
        (
            "[lan, studio]",
            "studio",
            1,
            "a network the project does not have",
        ),
        ("[lan, lan]", "lan]", 1, "the same network twice"),
        ("[lan, vpn]", "vpn]", 1, "a network on no wire"),
        ("[air]", "air]", 1, "a network on no wire"),
    ] {
        let cables = format!(
            "cables:\n  - name: wire\n    between: [gw, files]\n    networks: {networks}\n"
        );
        let source =
            cabled_office(&cables).replace("machines:\n", &format!("{wireless}machines:\n"));
        let read = atomos_config::project::read(atomos_config::project::FILE, &source);
        let (location, field, said) = invalid_at(read);
        assert_eq!(
            (location, field.as_str(), said.as_str()),
            (
                place_of(&source, needle, occurrence),
                "cables.networks",
                problem
            ),
            "{networks}"
        );
    }
}

/// Verifies: REQ-NET-507. Technique: partition over names (a network's, a
/// link's, an earlier cable's; one that is no name). Oracle: specification
/// (a cable's name is one among the networks, the links and the cables,
/// written as every name is).
#[test]
fn a_cable_named_as_a_network_a_link_or_another_cable_is_refused_at_its_name() {
    let two = "cables:\n  - name: wire\n    between: [gw, files]\n    networks: [lan]\n  - name: \
               wire\n    between: [gw, print]\n    networks: [guests]\n";
    for (cables, needle, occurrence, problem) in [
        (
            "cables:\n  - name: lan\n    between: [gw, files]\n    networks: [guests]\n".to_owned(),
            "name: lan\n    between",
            1,
            "the same network, link or cable name twice",
        ),
        (
            two.to_owned(),
            "name: wire",
            2,
            "the same network, link or cable name twice",
        ),
        (
            "cables:\n  - name: Wire_1\n    between: [gw, files]\n    networks: [lan]\n".to_owned(),
            "Wire_1",
            1,
            "not a name",
        ),
    ] {
        let source = cabled_office(&cables);
        let read = atomos_config::project::read(atomos_config::project::FILE, &source);
        let (location, field, said) = invalid_at(read);
        let at = place_of(&source, needle, occurrence);
        let at = if needle.starts_with("name: ") {
            Location {
                column: at.column + 6,
                ..at
            }
        } else {
            at
        };
        assert_eq!(
            (location, field.as_str(), said.as_str()),
            (at, "cables.name", problem),
            "{cables}"
        );
    }
}

/// Verifies: REQ-NET-507. Technique: partition (one end on the network,
/// the other not). Oracle: specification (both machines are on every
/// network the cable carries).
#[test]
fn a_network_one_end_of_its_cable_is_not_on_is_refused_at_the_cable_s_line() {
    let cables = "cables:\n  - name: wire\n    between: [gw, print]\n    networks: [lan, guests]\n";
    let source = cabled_office(cables);
    // The file server at no end of it, its vault taken out with it.
    let files = CABLED_FILES.replace("vault:\n  unlock: passphrase\n", "");
    let print = format!("{CABLED_PRINT}vault:\n  unlock: passphrase\n");
    let invalid = refused(cabled(cables, (CABLED_ROUTER, &files, &print)));
    assert_eq!(
        (
            invalid.location,
            invalid.field.as_str(),
            invalid.problem.as_str()
        ),
        (
            place_of(&source, "guests]", 1),
            "cables.networks",
            "a network a cable carries that one of its ends is not on"
        )
    );
    assert_eq!(invalid.path, atomos_config::project::FILE);
    assert!(invalid.found.contains("print"), "{}", invalid.found);
}

/// Verifies: REQ-NET-507. Technique: partition (two cables of one machine
/// carrying one network; two carrying another each). Oracle: specification
/// (a network is on one socket of a machine, and a socket on one cable).
#[test]
fn two_cables_that_carry_one_network_at_one_machine_are_refused_naming_both() {
    let cables = "cables:\n  - name: one\n    between: [gw, files]\n    networks: [lan]\n  - \
                  name: two\n    between: [gw, print]\n    networks: [lan]\n";
    let source = cabled_office(cables);
    let read = atomos_config::project::read(atomos_config::project::FILE, &source);
    let contradiction = contradicted(read);
    assert_eq!(
        contradiction.problem,
        "the cables one and two both carry lan at gw"
    );
    assert_eq!(
        (
            contradiction.primary.location,
            contradiction.primary.field.as_str()
        ),
        (place_of(&source, "lan]", 2), "cables.networks")
    );
    assert_eq!(
        contradiction
            .related
            .iter()
            .map(|anchor| anchor.location)
            .collect::<Vec<_>>(),
        [place_of(&source, "lan]", 1)]
    );
    // Each a network of its own at the router: two sockets, two cables.
    let apart = "cables:\n  - name: one\n    between: [gw, files]\n    networks: [lan]\n  - \
                 name: two\n    between: [gw, print]\n    networks: [guests]\n";
    let print_on_guests = "networks:\n  - network: guests\n    role: consumer\nvault:\n  unlock: \
                           passphrase\n";
    let machines =
        cabled(apart, (CABLED_ROUTER, CABLED_FILES, print_on_guests)).expect("two cables");
    let names: Vec<&str> = machines[0]
        .cables
        .iter()
        .map(|cable| cable.name.as_str())
        .collect();
    assert_eq!(names, ["one", "two"]);
}

/// Verifies: REQ-NET-507. Technique: partition over the sockets a machine's
/// file names (the cable's networks alone on theirs; another beside them).
/// Oracle: specification (MACsec secures the whole socket, so a socket a
/// cable's networks are on carries those networks alone).
#[test]
fn a_network_beside_a_cable_s_on_its_socket_is_refused_naming_both_lines() {
    let cables = "cables:\n  - name: wire\n    between: [gw, files]\n    networks: [lan]\n";
    let shared = "\
networks:
  - network: lan
    role: consumer
    socket: pci-0000:03:00.0
    tagged: false
  - network: guests
    role: consumer
    socket: pci-0000:03:00.0
    tagged: true
vault:
  unlock: passphrase
";
    let source = cabled_office(cables);
    let contradiction = contradicted(cabled(cables, (CABLED_ROUTER, shared, CABLED_PRINT)));
    assert_eq!(
        contradiction.problem,
        "files's socket pci-0000:03:00.0 carries lan, which the cable wire carries, and guests, \
         which it does not"
    );
    assert_eq!(
        (
            contradiction.primary.location,
            contradiction.primary.file.as_deref()
        ),
        (place_of(&source, "lan]", 1), None)
    );
    assert_eq!(
        contradiction
            .related
            .iter()
            .map(|anchor| (anchor.file.as_deref(), anchor.location))
            .collect::<Vec<_>>(),
        [
            (
                Some("files.atomos.yaml"),
                place_of(shared, "pci-0000:03:00.0", 1)
            ),
            (
                Some("files.atomos.yaml"),
                place_of(shared, "pci-0000:03:00.0", 2)
            ),
        ]
    );
    // Both networks on the cable: one socket, one cable, nothing beside.
    let both = "cables:\n  - name: wire\n    between: [gw, files]\n    networks: [lan, guests]\n";
    let machines = cabled(both, (CABLED_ROUTER, shared, CABLED_PRINT)).expect("assembles");
    assert_eq!(machines[1].cables[0].networks, ["lan", "guests"]);
    // Another socket for `guests`: nothing beside `lan` on its own.
    let apart = shared.replacen(
        "socket: pci-0000:03:00.0\n    tagged: true",
        "socket: pci-0000:04:00.0\n    tagged: false",
        1,
    );
    cabled(cables, (CABLED_ROUTER, &apart, CABLED_PRINT)).expect("each on its own socket");
}

/// Verifies: REQ-NET-507. Technique: partition over the sockets a machine's
/// file names for a cable's networks (one, as above; two). Oracle:
/// specification (a cable joins one socket at each end, the one MACsec
/// secures).
#[test]
fn a_cable_s_networks_on_two_sockets_of_one_end_are_refused_naming_both_lines() {
    let both = "cables:\n  - name: wire\n    between: [gw, files]\n    networks: [lan, guests]\n";
    let split = "\
networks:
  - network: lan
    role: consumer
    socket: pci-0000:03:00.0
    tagged: false
  - network: guests
    role: consumer
    socket: pci-0000:04:00.0
    tagged: false
vault:
  unlock: passphrase
";
    let source = cabled_office(both);
    let contradiction = contradicted(cabled(both, (CABLED_ROUTER, split, CABLED_PRINT)));
    assert_eq!(
        contradiction.problem,
        "files puts lan on the socket pci-0000:03:00.0 and guests on pci-0000:04:00.0, and the \
         cable wire carries both"
    );
    assert_eq!(
        (
            contradiction.primary.location,
            contradiction.primary.file.as_deref()
        ),
        (place_of(&source, "[lan, guests]", 1), None)
    );
    assert_eq!(
        contradiction
            .related
            .iter()
            .map(|anchor| (anchor.file.as_deref(), anchor.location))
            .collect::<Vec<_>>(),
        [
            (Some("files.atomos.yaml"), place_of(split, "pci-0000:03", 1)),
            (Some("files.atomos.yaml"), place_of(split, "pci-0000:04", 1)),
        ]
    );
}

/// The router of [`cabled_office`], at the end of a cable to the file
/// server carrying `carried`, bound by settings that put `lan` on
/// `lan_socket` and `guests` on `guests_socket`, with the bonds `bonds`.
fn bound_router(
    carried: &str,
    (lan_socket, guests_socket): (&str, &str),
    bonds: Vec<atomos_config::machine::Bonded>,
) -> Result<(), atomos_config::machine::Unbindable> {
    let mut machines =
        cabled_as_written(GW_FILES.replace("[lan, guests]", carried).as_str()).expect("assembles");
    let mut router = machines.remove(0);
    router.bind(atomos_config::machine::Machine {
        hostname: "gw".to_owned(),
        profiles: Vec::new(),
        bound: vec!["lan".to_owned(), "guests".to_owned()],
        tagged: vec!["guests".to_owned()],
        bonds,
        sockets: vec![
            ("lan".to_owned(), lan_socket.to_owned()),
            ("guests".to_owned(), guests_socket.to_owned()),
        ],
    })
}

/// Where the project file of a cable carrying `carried` writes its
/// networks, as [`bound_router`] writes it.
fn carried_at(carried: &str) -> Location {
    let source = cabled_office(&GW_FILES.replace("[lan, guests]", carried));
    place_of(&source, carried, 1)
}

/// Verifies: REQ-NET-507. Technique: partition over the sockets the
/// settings name (a cable's network alone on its socket; another beside
/// it; a cable's two networks on one socket; on two). Oracle:
/// specification (as the file's sockets are held).
#[test]
fn settings_that_put_a_network_beside_a_cable_s_on_its_socket_are_refused() {
    let (one, other) = ("52:54:00:00:00:01", "52:54:00:00:00:02");
    bound_router("[lan]", (one, other), Vec::new()).expect("apart");
    bound_router("[lan, guests]", (one, one), Vec::new()).expect("both on the cable's socket");
    let split = bound_router("[lan, guests]", (one, other), Vec::new()).expect_err("split");
    assert_eq!(
        split,
        atomos_config::machine::Unbindable::SplitCable(Box::new(
            atomos_config::project::SplitCable {
                cable: "gw-files".to_owned(),
                declared: carried_at("[lan, guests]"),
                first: "lan".to_owned(),
                socket: one.to_owned(),
                second: "guests".to_owned(),
                other: other.to_owned(),
            }
        ))
    );
    // Said with the line of the project file the cable's networks are on.
    let said = atomos_error::said(&split);
    let line = format!(
        "atomos.project.yaml, line {}",
        carried_at("[lan, guests]").line
    );
    assert!(
        said.contains("a cable joins one socket at each end") && said.contains(&line),
        "{said}"
    );
    let refusal = bound_router("[lan]", (one, one), Vec::new()).expect_err("shared");
    let atomos_config::machine::Unbindable::SharedSocket(shared) = &refusal else {
        panic!("a shared socket, not {refusal:?}");
    };
    assert_eq!(
        **shared,
        atomos_config::project::SharedSocket {
            cable: "gw-files".to_owned(),
            declared: carried_at("[lan]"),
            peer: "files".to_owned(),
            socket: "52:54:00:00:00:01".to_owned(),
            carried: "lan".to_owned(),
            beside: "guests".to_owned(),
        }
    );
    let said = atomos_error::said(&refusal);
    assert!(
        said.contains("MACsec secures the whole socket")
            && said.contains("crosses the cable to files")
            && said.contains(&format!(
                "atomos.project.yaml, line {}",
                carried_at("[lan]").line
            )),
        "{said}"
    );
}

/// Verifies: REQ-NET-507. Technique: partition over the bonds the
/// settings name (a cable's network on a bond; a network no cable
/// carries on one). Oracle: specification (a cable joins one socket of
/// each machine, and a bond is several wires).
#[test]
fn settings_that_put_a_cable_s_network_on_a_bond_are_refused() {
    let bonded = |network: &str| {
        vec![atomos_config::machine::Bonded {
            network: network.to_owned(),
            mode: "active-backup".to_owned(),
            sockets: vec![
                "52:54:00:00:00:01".to_owned(),
                "52:54:00:00:00:02".to_owned(),
            ],
        }]
    };
    let alone = "52:54:00:00:00:03";
    bound_router("[lan]", (alone, "bond0"), bonded("guests")).expect("guests is on no cable");
    let refusal = bound_router("[lan]", ("bond0", alone), bonded("lan")).expect_err("bonded");
    assert_eq!(
        refusal,
        atomos_config::machine::Unbindable::BondedCable(Box::new(
            atomos_config::project::BondedCable {
                cable: "gw-files".to_owned(),
                declared: carried_at("[lan]"),
                network: "lan".to_owned(),
                sockets: vec![
                    "52:54:00:00:00:01".to_owned(),
                    "52:54:00:00:00:02".to_owned()
                ],
            }
        ))
    );
    let said = atomos_error::said(&refusal);
    assert!(said.contains("a bond is several wires"), "{said}");
}

/// Verifies: REQ-NET-507. Technique: partition over the sockets a machine's
/// file names for a cable's network (a bond; a single socket; a bond under
/// a network no cable carries). Oracle: specification (a cable joins one
/// socket of each machine, and a bond is several wires).
#[test]
fn a_cable_s_network_on_a_bond_is_refused_at_its_socket_line() {
    let cables = "cables:\n  - name: wire\n    between: [gw, files]\n    networks: [lan]\n";
    let bonded = "\
networks:
  - network: lan
    role: consumer
    socket: bond0
    tagged: false
  - network: guests
    role: consumer
vault:
  unlock: passphrase
bonds:
  - name: bond0
    mode: active-backup
    sockets: [pci-0000:03:00.0, pci-0000:03:00.1]
";
    let invalid = refused(cabled(cables, (CABLED_ROUTER, bonded, CABLED_PRINT)));
    assert_eq!(
        (
            invalid.path.as_str(),
            invalid.location,
            invalid.field.as_str(),
            invalid.problem.as_str()
        ),
        (
            "files.atomos.yaml",
            place_of(bonded, "bond0", 1),
            "networks.socket",
            "a network a cable carries on a bond"
        )
    );
    assert!(
        invalid.found.contains("a bond of 2 sockets"),
        "{}",
        invalid.found
    );
    // The cable on `guests` instead: the bond carries no network of it.
    let guests = cables.replace("[lan]", "[guests]");
    cabled(&guests, (CABLED_ROUTER, bonded, CABLED_PRINT)).expect("lan's bond is on no cable");
}

/// A project of `count` single machines on `lan`, the first its router,
/// each cable's end with a vault, and a cable between each pair `pairs` names by
/// index, each on a network of its own that the router runs and both ends
/// are on.
fn cabled_machines(count: usize, pairs: &[(usize, usize)]) -> (String, Vec<String>) {
    use std::fmt::Write as _;

    let (mut networks, mut machines, mut cables) = (String::new(), String::new(), String::new());
    let mut router = String::from(
        "networks:\n  - network: uplink\n    role: consumer\n  - network: lan\n    role: \
         provider\n",
    );
    for index in 0..pairs.len() {
        let vlan = 100 + index;
        write!(
            networks,
            "  - name: wire-net-{index}\n    range: 10.{index}.0.0/24\n    vlan: {vlan}\n"
        )
        .expect("a network");
        write!(
            router,
            "  - network: wire-net-{index}\n    role: provider\n"
        )
        .expect("its provider");
    }
    router.push_str("dns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n");
    for machine in 0..count {
        write!(machines, "  - name: m{machine}\n    instances: one\n").expect("a machine");
    }
    // A project without cables writes no `cables:`, which empty is refused.
    for (index, (a, b)) in pairs.iter().enumerate() {
        let head = if index == 0 { "cables:\n" } else { "" };
        write!(
            cables,
            "{head}  - name: c{index}\n    between: [m{a}, m{b}]\n    networks: [wire-net-{index}]\n"
        )
        .expect("a cable");
    }
    let project = format!(
        "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    timezone: \
         Europe/Berlin\nnetworks:\n  - name: uplink\n    internet: exposed\n  - name: lan\n    \
         range: 192.168.10.0/24\n    vlan: 10\n{networks}machines:\n{machines}{cables}"
    );
    let mut files = vec![router];
    for machine in 1..count {
        let mut file = String::from("networks:\n  - network: lan\n    role: consumer\n");
        let mut an_end = false;
        for (index, (a, b)) in pairs.iter().enumerate() {
            if *a == machine || *b == machine {
                write!(file, "  - network: wire-net-{index}\n    role: consumer\n")
                    .expect("its end");
                an_end = true;
            }
        }
        // A vault where the machine carries a cable's key, and none where it
        // would hold nothing.
        if an_end {
            file.push_str("vault:\n  unlock: passphrase\n");
        }
        files.push(file);
    }
    (project, files)
}

proptest! {
    // Each case assembles a whole project of up to six machines.
    #![proptest_config(atomos_testkit::properties::with_cases(32))]

    /// Verifies: REQ-CRYPTO-137. Technique: property over projects of three
    /// to six machines and up to five cables between distinct pairs.
    /// Oracle: invariant (a key per cable: both ends name one entry, which
    /// holds its one name, and no third machine carries it).
    #[test]
    fn every_cable_s_key_is_its_two_ends_and_no_third_machine_s(
        count in 3_usize..=6,
        chosen in proptest::collection::vec((0_usize..6, 0_usize..6), 0..=5),
    ) {
        let pairs: Vec<(usize, usize)> = chosen
            .into_iter()
            .map(|(a, b)| (a % count, b % count))
            .filter(|(a, b)| a != b)
            .collect();
        let (project, files) = cabled_machines(count, &pairs);
        let named: Vec<(String, &str)> = files
            .iter()
            .enumerate()
            .map(|(index, file)| (format!("m{index}"), file.as_str()))
            .collect();
        let by_name: Vec<(&str, &str)> =
            named.iter().map(|(name, file)| (name.as_str(), *file)).collect();
        let machines = atomos_config::recommended::by_name(&project, &by_name)
            .unwrap_or_else(|error| panic!("{}\n{project}", atomos_error::said(&error)));
        for (index, (a, b)) in pairs.iter().enumerate() {
            let entry = format!("macsec_c{index}");
            for (machine, config) in machines.iter().enumerate() {
                let ends: Vec<&CableEnd> = config
                    .cables
                    .iter()
                    .filter(|cable| cable.name == format!("c{index}"))
                    .collect();
                let carried = config
                    .references()
                    .iter()
                    .any(|reference| reference.entry == entry);
                if machine == *a || machine == *b {
                    let other = if machine == *a { *b } else { *a };
                    prop_assert_eq!(ends.len(), 1);
                    prop_assert_eq!(&ends[0].entry, &entry);
                    prop_assert_eq!(&ends[0].peer.name, &format!("m{other}"));
                    prop_assert!(carried, "m{machine} carries {entry}");
                } else {
                    prop_assert!(ends.is_empty() && !carried, "m{machine} carries {entry}");
                }
            }
        }
    }
}
