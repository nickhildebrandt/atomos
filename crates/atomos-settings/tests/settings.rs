// SPDX-License-Identifier: Apache-2.0

//! The file that says which machine this is.
//!
//! What is worth testing here is not that YAML parses. It is the small set of
//! things a file can say that would cost a machine its next boot — two networks
//! arriving untagged on one socket, a disk in two pools, a name the kernel will
//! not take — and the round trip, because this file is written by a program and
//! then read by a person at the worst possible moment.

use atomos_network_plan::{Found, UsbDevice};
use atomos_settings::{Adapter, Address, Bond, Declared, Error, Mode, Pool, Settings, Wiring};

/// A machine with one uplink on a bond of two sockets, one internal network,
/// and a guest network tagged on the same socket as the internal one.
fn gateway() -> Settings {
    Settings {
        hostname: Some("gw01".to_owned()),
        bonds: vec![Bond {
            name: "uplink".to_owned(),
            mode: Mode::Lacp,
            sockets: vec![
                "a4:bb:6d:00:1f:01".to_owned(),
                "a4:bb:6d:00:1f:03".to_owned(),
            ],
        }],
        networks: vec![
            Wiring {
                network: "wan".to_owned(),
                socket: "uplink".to_owned(),
                tagged: false,
            },
            Wiring {
                network: "private".to_owned(),
                socket: "a4:bb:6d:00:1f:02".to_owned(),
                tagged: false,
            },
            Wiring {
                network: "guests".to_owned(),
                socket: "a4:bb:6d:00:1f:02".to_owned(),
                tagged: true,
            },
        ],
        adapters: vec![
            adapter("a4:bb:6d:00:1f:01", Found::Pci),
            adapter("a4:bb:6d:00:1f:03", Found::Pci),
            adapter(
                "a4:bb:6d:00:1f:02",
                Found::Usb(UsbDevice {
                    vendor: "0bda".parse().expect("a vendor"),
                    product: "8153".parse().expect("a product"),
                    serial: Some("000001".parse().expect("a serial")),
                }),
            ),
        ],
        pools: vec![Pool {
            pool: "data".to_owned(),
            disks: vec!["S3Z8NB0KA12345".to_owned(), "S3Z8NB0KA67890".to_owned()],
            adopt: false,
        }],
        layout: Some("0e5c1d2b9a7f4e63".to_owned()),
    }
}

/// The adapter at `address`, found `bus`.
fn adapter(address: &str, bus: Found) -> Adapter {
    Adapter {
        adapter: address.parse().expect("an address"),
        bus,
    }
}

/// The `adapters` of settings whose sockets by address are `addresses`,
/// each found in a PCI slot.
fn recorded_on_pci(addresses: &[&str]) -> String {
    let entries: String = addresses
        .iter()
        .map(|address| ["  - adapter: ", address, "\n    bus: pci\n"].concat())
        .collect();
    format!("adapters:\n{entries}")
}

/// The smallest thing that is still settings: a machine with a name.
const BARE: &str = "hostname: box\n";

fn bare(rest: &str) -> String {
    format!("hostname: box\n{rest}")
}

// --- the round trip ----------------------------------------------------

#[test]
fn what_was_written_is_what_comes_back() {
    let written = gateway().written();
    assert_eq!(
        Settings::read(&written).expect("it reads what it wrote"),
        gateway()
    );
}

#[test]
fn a_file_read_and_written_again_is_the_same_bytes() {
    // §13, and the reason it matters for this file in particular: two machines
    // bound the same way have identical files, so a difference between two of
    // them is a difference worth looking at -- and a file that changed by being
    // read and saved would be a difference nobody made.
    let written = gateway().written();
    let again = Settings::read(&written)
        .expect("it reads what it wrote")
        .written();
    assert_eq!(again, written);
}

#[test]
fn text_yaml_would_read_as_something_else_comes_back_as_written() {
    // Written plain, a serial with a comma came back as two disks, one with
    // ` #` in it came back cut off at the comment, and a `]` made the reader
    // refuse the writer's own file.
    let mut settings = gateway();
    settings.pools = vec![Pool {
        pool: "data".to_owned(),
        disks: vec![
            "WD 123, X9".to_owned(),
            "WD #x".to_owned(),
            "S1]".to_owned(),
            "12345".to_owned(),
            "a\"b\\c".to_owned(),
        ],
        adopt: false,
    }];
    settings.layout = Some("true".to_owned());
    let written = settings.written();
    assert_eq!(
        Settings::read(&written).expect("it reads what it wrote"),
        settings,
        "{written}"
    );
}

#[test]
fn a_character_yaml_holds_only_escaped_comes_back_as_written() {
    // The byte order mark and the noncharacters U+FFFE and U+FFFF are no
    // control characters, so a serial or a layout may hold them -- and
    // atomos's YAML holds them only escaped: written as they are, they made
    // the reader refuse the writer's own file.
    let mut settings = gateway();
    settings.pools[0].disks = vec!["S3Z8\u{feff}".to_owned(), "S\u{fffe}9".to_owned()];
    settings.layout = Some("0e5c\u{ffff}".to_owned());
    let written = settings.written();
    assert!(written.contains("\"S3Z8\\ufeff\""), "{written}");
    assert_eq!(
        Settings::read(&written).expect("it reads what it wrote"),
        settings,
        "{written}"
    );
}

#[test]
fn a_value_cannot_write_a_line_of_its_own() {
    // The reader refuses a control character in a serial, but the writer is
    // handed values by a program, and a newline written raw would be a field
    // the file never had: here, a layout nobody installed against.
    let mut settings = gateway();
    settings.pools[0].disks = vec!["S1\nlayout: forged".to_owned()];
    settings.layout = None;
    let written = settings.written();
    assert!(
        !written
            .lines()
            .any(|line| line.starts_with("layout: forged")),
        "{written}"
    );
    let Err(error) = Settings::read(&written) else {
        panic!("a serial with a newline in it is no disk there is");
    };
    let Error::Unusable { field, value, .. } = &error.error else {
        panic!("{}", atomos_error::said(&error));
    };
    assert_eq!(
        (*field, value.as_str()),
        ("pools.disks", "S1\nlayout: forged")
    );
}

#[test]
fn what_it_writes_says_what_each_line_is_for() {
    // The file is read by somebody at three in the morning who has never seen
    // one. It carries its own explanation, and it says what may never be in it.
    let written = gateway().written();
    assert!(written.contains("No secret belongs in here"), "{written}");
    assert!(written.contains("by serial number"), "{written}");
    assert!(written.contains("arrives untagged"), "{written}");
    // And each value as it is, escaped only where it has to be.
    assert!(written.contains("\nhostname: \"gw01\"\n"), "{written}");
}

#[test]
fn who_names_the_machine_is_its_image_s_to_say() {
    use atomos_settings::Naming;
    // A class's device (Q-273): its image names it at boot, and its settings
    // carry its wiring and disks alone -- and written back, say so.
    let wired = "networks:\n  - network: lan\n    socket: pci-0000:00:10.0\n    tagged: false\n";
    let device = Settings::read_for(wired, Naming::ByItsImage).expect("a device's wiring");
    assert_eq!(device.hostname, None);
    let written = device.written();
    assert!(!written.contains("hostname:"), "{written}");
    assert!(written.contains("its image names at boot"), "{written}");
    assert_eq!(Settings::read(&written).expect("again"), device);
    // A name there would be one device's in the image every device boots:
    // refused at its line and column.
    let named = format!("# a desk\nhostname: desk01\n{wired}");
    let refused = Settings::read_for(&named, Naming::ByItsImage).expect_err("named in a class");
    assert_eq!(
        refused.position,
        Some((2, 11)),
        "{}",
        atomos_error::said(&refused)
    );
    assert_eq!(
        refused.error,
        Error::NamedInAClass {
            name: "desk01".to_owned()
        }
    );
    // A single machine's settings name it, and have to.
    Settings::read_for(&named, Naming::Itself).expect("its own name");
    let unnamed = Settings::read_for(wired, Naming::Itself).expect_err("a single machine");
    assert_eq!((unnamed.position, unnamed.error), (None, Error::Unnamed));
    // Read for no image, either is settings.
    Settings::read(wired).expect("no image to ask");
}

#[test]
fn whose_file_it_is_is_read_from_its_name_whatever_else_it_holds() {
    // Requirement: a disk's settings tell whose installation it is to a
    // Setup of another version (roadmap M8.50) -- the name alone, every
    // other key let be.
    let named = |written: &str| Settings::machine_named(written);
    assert_eq!(named(&gateway().written()).as_deref(), Some("gw01"));
    assert_eq!(named(BARE).as_deref(), Some("box"));
    // A key no settings take today, or a field held to a rule this reader
    // refuses: the strict reader refuses the file, the name stands.
    for later in [
        bare("added-later: [1, 2]\n"),
        bare("networks:\n  - network: lan\n    socket: nowhere\n    tagged: maybe\n"),
    ] {
        assert!(Settings::read(&later).is_err(), "{later}");
        assert_eq!(named(&later).as_deref(), Some("box"), "{later}");
    }
    // No name: a class's device's file, no YAML, or a name no
    // configuration gives.
    for unnamed in [
        "networks: []\n",
        "hostname: [\n",
        "hostname: Box\n",
        "hostname: [box]\n",
        "",
    ] {
        assert_eq!(named(unnamed), None, "{unnamed:?}");
    }
}

/// Verifies: M8.64. Technique: example. Oracle: specification.
#[test]
fn a_disk_is_placed_at_the_line_and_column_its_serial_is_written_at() {
    // Requirement: a refusal of a disk the settings name points at the
    // line that names it (setupserials; realuse-r4-3). Technique: example
    // -- in brackets, in a block list, quoted, in a second pool; a serial
    // the file does not name; a file that does not read. Oracle: the
    // columns counted by hand, from one.
    let written = bare(
        "pools:\n  - pool: data\n    disks: [S1, \"S 2\"]\n  - pool: more\n    disks:\n      \
         - S3\n",
    );
    for (serial, place) in [
        ("S1", Some((4, 13))),
        ("S 2", Some((4, 17))),
        ("S3", Some((7, 9))),
        ("S4", None),
    ] {
        assert_eq!(
            Settings::disk_written_at(&written, serial),
            place,
            "{serial}"
        );
    }
    assert_eq!(Settings::disk_written_at("pools: [\n", "S1"), None);
}

/// A machine's settings with its pools on the disks `serials`, as many
/// to a pool as `sizes` says in turn, each pool named `p<n>`: settings that
/// read, whatever the serials.
fn pooled(serials: &[String], sizes: &[usize]) -> Settings {
    let mut rest = serials;
    let mut pools = Vec::new();
    for (number, size) in sizes.iter().cycle().enumerate() {
        if rest.is_empty() {
            break;
        }
        let (disks, after) = rest.split_at((*size).clamp(1, rest.len()));
        pools.push(Pool {
            pool: format!("p{number}"),
            disks: disks.to_vec(),
            adopt: false,
        });
        rest = after;
    }
    Settings {
        hostname: Some("box".to_owned()),
        bonds: Vec::new(),
        networks: Vec::new(),
        adapters: Vec::new(),
        pools,
        layout: None,
    }
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: M8.64. Technique: property. Oracle: specification.
    #[test]
    fn every_disk_of_settings_written_is_placed_at_its_serial_and_no_other_serial_is(
        serials in proptest::collection::btree_set("[A-Za-z0-9_.:-]{1,20}", 1..8),
        sizes in proptest::collection::vec(1_usize..4, 1..4),
        absent in "[A-Za-z0-9_.:-]{1,20}",
    ) {
        // Invariant of the place a refusal points at (setupserials review,
        // finding 4): in settings as atomos writes them, every disk's place
        // is the line and column its serial begins at -- the opening quote
        // the writer puts each serial in -- and a serial the settings do
        // not name has none.
        let serials: Vec<String> = serials.into_iter().collect();
        let written = pooled(&serials, &sizes).written();
        let lines: Vec<&str> = written.lines().collect();
        for serial in &serials {
            let place = Settings::disk_written_at(&written, serial);
            proptest::prop_assert!(place.is_some(), "{} is not placed in\n{}", serial, written);
            let (line, column) = place.unwrap_or_default();
            let text = lines
                .get(usize::try_from(line).unwrap_or(usize::MAX).wrapping_sub(1))
                .copied()
                .unwrap_or_default();
            let from: String = text
                .chars()
                .skip(usize::try_from(column).unwrap_or(usize::MAX).saturating_sub(1))
                .collect();
            proptest::prop_assert!(
                from.starts_with(&format!("\"{serial}\"")),
                "{} placed at {}:{}, where the line reads {:?}",
                serial,
                line,
                column,
                text
            );
        }
        if !serials.contains(&absent) {
            proptest::prop_assert_eq!(Settings::disk_written_at(&written, &absent), None);
        }
    }
}

#[test]
fn a_machine_with_nothing_bound_yet_is_still_settings() {
    let settings = Settings::read(BARE).expect("a name is enough");
    assert_eq!(settings.hostname.as_deref(), Some("box"));
    assert_eq!(settings.networks, Vec::<atomos_settings::Wiring>::new());
    assert_eq!(settings.pools, Vec::<atomos_settings::Pool>::new());
    assert_eq!(settings.layout, None);
    // And it round-trips without inventing the sections it has nothing to say
    // about.
    let written = settings.written();
    assert!(!written.contains("networks:"), "{written}");
    assert!(!written.contains("layout:"), "{written}");
    assert_eq!(Settings::read(&written).expect("again"), settings);
}

// --- what a machine is asked about itself ------------------------------

#[test]
fn the_socket_answers_to_the_name_of_its_untagged_network() {
    // Which is the whole reason the socket rule is required: a tagged network's
    // parent is the name the socket was renamed to, and that name is the
    // untagged network on it.
    let settings = gateway();
    assert_eq!(
        settings.socket_is_called("a4:bb:6d:00:1f:02"),
        Some("private")
    );
    assert_eq!(settings.socket_is_called("a4:bb:6d:00:1f:09"), None);

    let guests = settings
        .networks
        .iter()
        .find(|wiring| wiring.network == "guests")
        .expect("it is bound");
    assert!(guests.tagged);
    assert_eq!(
        settings.socket_is_called(&guests.socket),
        Some("private"),
        "so the VLAN device hangs off `private`"
    );
}

// --- what is refused ---------------------------------------------------

#[test]
fn an_empty_name_serial_or_layout_is_refused_where_it_was_written() {
    for (rest, named, line) in [
        ("pools:\n  - pool: \"\"\n    disks: [a]\n", "pools.pool", 3),
        (
            "pools:\n  - pool: data\n    disks: [\"\"]\n",
            "pools.disks",
            4,
        ),
        ("layout: \"\"\n", "layout", 2),
    ] {
        let Err(error) = Settings::read(&bare(rest)) else {
            panic!("{named} empty is not a {named}");
        };
        let Error::Unusable { field, .. } = &error.error else {
            panic!("{}", atomos_error::said(&error));
        };
        assert_eq!(*field, named);
        assert_eq!(
            error.position.map(|(at, _)| at),
            Some(line),
            "{}",
            atomos_error::said(&error)
        );
    }
}

#[test]
fn something_that_is_not_a_settings_file_says_so() {
    let Err(error) = Settings::read("this is a shopping list\n") else {
        panic!("that is not settings");
    };
    assert!(
        matches!(error.error, Error::Unreadable { .. }),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn yaml_s_grammar_is_said_in_the_terms_the_file_is_written_in() {
    for (written, said) in [
        ("- ", "expected `key: value` lines here"),
        (
            "hostname: box\nnetworks: [a]\n",
            "expected `key: value` lines here",
        ),
        (
            "hostname: box\nnetworks:\n  - network: wan\n    tagged: maybe\n",
            "expected true or false here",
        ),
        ("hostname: box\nnetworks: wan\n", "expected a list here"),
        ("hostname: [box\n", "a `[` that is never closed"),
        ("hostname: [box]\n", "expected a single value here"),
        ("hostname:\n", "expected a value here, and found none"),
        ("hostname: box\n---\n", "a file is one document"),
    ] {
        let Err(error) = Settings::read(written) else {
            panic!("{written:?} is no settings file");
        };
        let message = error.to_string();
        assert!(message.contains(said), "for {written:?}: {message}");
        for theirs in ["start", "scalar", "Option<", "from_multiple", "u32"] {
            assert!(!message.contains(theirs), "for {written:?}: {message}");
        }
    }
}

#[test]
fn a_file_that_does_not_parse_says_where_and_nothing_more() {
    // The position the way every refusal gives it; none of the lines around
    // it, which could hold a passphrase that never belonged here; and not the
    // parser's advice to the program that called it.
    let Err(error) = Settings::read("hostname: box\nhostname: again\n") else {
        panic!("a key written twice");
    };
    assert_eq!(
        error.position,
        Some((2, 1)),
        "{}",
        atomos_error::said(&error)
    );
    let said = error.to_string();
    assert!(said.starts_with("2:1: "), "{said}");
    assert!(!said.contains("DuplicateKeyPolicy"), "{said}");
    assert!(!said.contains(" | "), "{said}");
    assert!(!said.contains("at line"), "said once: {said}");
}

#[test]
fn a_name_the_kernel_would_not_take_is_refused() {
    // And a name that starts with a digit, which DNS would take and no
    // machine's configuration gives it.
    for name in [
        "",
        "-gw",
        "gw-",
        "GW01",
        "gw01.office.example.com",
        "gw_01",
        "1gw",
    ] {
        let source = format!("hostname: \"{name}\"\n");
        let Err(error) = Settings::read(&source) else {
            panic!("{name:?} is not a hostname");
        };
        assert!(
            error.to_string().contains("hostname"),
            "{}",
            atomos_error::said(&error)
        );
    }
    // Said where the name was written.
    let Err(error) = Settings::read("# a machine\nhostname: GW01\n") else {
        panic!("not a hostname");
    };
    assert_eq!(
        error.position,
        Some((2, 11)),
        "{}",
        atomos_error::said(&error)
    );
    // Sixty-three is the label limit, and the limit is the last name that works.
    let source = format!("hostname: {}\n", "a".repeat(63));
    assert!(Settings::read(&source).is_ok());
    let source = format!("hostname: {}\n", "a".repeat(64));
    assert!(Settings::read(&source).is_err());
}

#[test]
fn a_socket_is_named_by_its_hardware_address_or_its_pci_slot() {
    // The slot as udev's ID_PATH has it, which a `.link` file matches with
    // `Path=` (Q-119): the same on every machine of one build.
    for (socket, adapters) in [
        ("a4:bb:6d:00:1f:01", recorded_on_pci(&["a4:bb:6d:00:1f:01"])),
        ("pci-0000:03:00.0", String::new()),
        ("pci-0001:1f:1f.7", String::new()),
    ] {
        let source = bare(&format!(
            "networks:\n  - network: wan\n    socket: \"{socket}\"\n    tagged: false\n{adapters}"
        ));
        Settings::read(&source)
            .unwrap_or_else(|error| panic!("{socket}: {}", atomos_error::said(&error)));
    }
}

#[test]
fn a_socket_that_is_not_a_socket_is_refused() {
    for address in [
        "enp3s0",
        "a4:bb:6d:00:1f",
        "A4:BB:6D:00:1F:01",
        "a4bb6d001f01",
        // A slot written another way than udev writes it: no domain, upper
        // case, a device past the thirty-second, a ninth function, no prefix.
        "pci-03:00.0",
        "pci-0000:03:0A.0",
        "pci-0000:03:20.0",
        "pci-0000:03:00.8",
        "0000:03:00.0",
        "pci-0000:03:00",
    ] {
        let source = bare(&format!(
            "networks:\n  - network: wan\n    socket: \"{address}\"\n    tagged: false\n"
        ));
        let Err(error) = Settings::read(&source) else {
            panic!("{address:?} is not a hardware address");
        };
        assert!(
            error.to_string().contains("networks.socket"),
            "{}",
            atomos_error::said(&error)
        );
    }
}

#[test]
fn two_networks_untagged_on_one_socket_are_refused() {
    // Untagged traffic has no tag to tell it apart, so one socket cannot be two
    // networks -- and a file that says so would produce a machine where the
    // firewall's rules are about a device carrying somebody else's traffic.
    let source = bare(
        "networks:\n  - network: wan\n    socket: a4:bb:6d:00:1f:01\n    tagged: false\n  \
         - network: private\n    socket: a4:bb:6d:00:1f:01\n    tagged: false\n",
    );
    let Err(error) = Settings::read(&source) else {
        panic!("one socket cannot be two networks");
    };
    assert!(
        error.to_string().contains("both untagged"),
        "{}",
        atomos_error::said(&error)
    );
    // At the second of the two, which is the one that cannot be.
    let line = source
        .lines()
        .position(|line| line.contains("network: private"))
        .expect("there");
    assert_eq!(
        error.position.map(|(at, _)| at),
        Some(line as u64 + 1),
        "{}",
        atomos_error::said(&error)
    );
}

/// A network the image declares, of a name and as a session or not.
fn declared_network(name: &str, session: bool) -> Declared {
    Declared {
        name: name.to_owned(),
        address: if session {
            Address::Pppoe {
                username: "isp-user".to_owned(),
                authentication: atomos_network_plan::Authentication::Chap,
                entry: "isp".to_owned(),
                renewal: atomos_network_plan::Renewal::Learnt,
            }
        } else {
            Address::Dhcp
        },
        vlan: Some(7),
        way_out: true,
        place: None,
        gateway: None,
        wlan: None,
        joined: None,
        range: None,
    }
}

#[test]
fn a_socket_with_only_tagged_networks_is_refused_unless_they_are_sessions() {
    // The socket rule is required rather than conventional: without an untagged
    // network the socket has no name, and a VLAN device has nothing to sit on
    // -- unless every network on it is a PPPoE session, which names it
    // (Q-121). Which networks are sessions is the image's to say, so the file
    // alone reads, and the check with the image is what refuses.
    let source = bare(&format!(
        "networks:\n  - network: guests\n    socket: a4:bb:6d:00:1f:01\n    tagged: true\n{}",
        recorded_on_pci(&["a4:bb:6d:00:1f:01"])
    ));
    let read = Settings::read(&source).expect("what the file alone cannot tell");
    let Err(error) = read.check_with(&[declared_network("guests", false)]) else {
        panic!("a socket with no network of its own is not wired");
    };
    assert!(
        error.to_string().contains("exactly one untagged"),
        "{}",
        atomos_error::said(&error)
    );
    read.check_with(&[declared_network("guests", true)])
        .expect("a socket only a PPPoE session uses");
    // As an image declares its sessions for its installation, by name
    // alone: the same rule, the same answers.
    assert!(read.check_sessions(&[]).is_err(), "no session declared");
    assert!(
        read.check_sessions(&["wan".to_owned()]).is_err(),
        "another network's session"
    );
    read.check_sessions(&["guests".to_owned()])
        .expect("the image says guests is a session");
}

#[test]
fn settings_put_together_without_a_file_are_held_to_the_same_rules() {
    // A configuration's own bindings (Q-119): what a file is refused for,
    // they are refused for too.
    let mut nameless = gateway();
    nameless.hostname = Some("GW01".to_owned());
    assert!(nameless.check().is_err(), "a name no machine can have");
    gateway().check().expect("the gateway's");

    let mut twice = gateway();
    twice.networks[2].tagged = false;
    let Err(error) = twice.check_bindings_with(&[declared_network("guests", false)]) else {
        panic!("one socket, two untagged networks");
    };
    assert!(
        error.to_string().contains("both untagged"),
        "{}",
        atomos_error::said(&error)
    );
    let only_tagged = Settings {
        networks: vec![Wiring {
            network: "guests".to_owned(),
            socket: "a4:bb:6d:00:1f:01".to_owned(),
            tagged: true,
        }],
        ..gateway()
    };
    assert!(
        only_tagged
            .check_bindings_with(&[declared_network("guests", false)])
            .is_err(),
        "and the socket rule, which needs the image"
    );
}

#[test]
fn one_network_bound_twice_is_refused() {
    let source = bare(
        "networks:\n  - network: wan\n    socket: a4:bb:6d:00:1f:01\n    tagged: false\n  \
         - network: wan\n    socket: a4:bb:6d:00:1f:02\n    tagged: false\n",
    );
    let Err(error) = Settings::read(&source) else {
        panic!("a network is on one socket");
    };
    assert!(
        error.to_string().contains("appears twice"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_network_with_no_name_is_refused() {
    let source =
        bare("networks:\n  - network: \"\"\n    socket: a4:bb:6d:00:1f:01\n    tagged: false\n");
    let Err(error) = Settings::read(&source) else {
        panic!("a binding with no network is a binding to nothing");
    };
    assert!(
        error.to_string().contains("networks.network"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_name_no_image_could_have_given_is_refused() {
    // The image declares the names and the settings only bind them, so a name
    // the image's rule refuses is a binding to nothing in any image.
    for (rest, field) in [
        (
            "networks:\n  - network: Private\n    socket: a4:bb:6d:00:1f:01\n    tagged: false\n",
            "networks.network",
        ),
        (
            "networks:\n  - network: sixteen_letters_\n    socket: a4:bb:6d:00:1f:01\n    \
             tagged: false\n",
            "networks.network",
        ),
        ("pools:\n  - pool: my_data\n    disks: [S1]\n", "pools.pool"),
    ] {
        let Err(error) = Settings::read(&bare(rest)) else {
            panic!("{rest:?} names nothing an image has");
        };
        let Error::Unusable { field: named, .. } = &error.error else {
            panic!("{}", atomos_error::said(&error));
        };
        assert_eq!(*named, field);
        assert!(
            error.to_string().contains("a letter first"),
            "{}",
            atomos_error::said(&error)
        );
    }
    // Digits and hyphens after the letter are an image's too.
    Settings::read(&bare("pools:\n  - pool: my-data2\n    disks: [S1]\n"))
        .expect("a name an image gives");
}

#[test]
fn a_control_character_is_refused_rather_than_printed_back() {
    // `atomos validate --settings` prints serials and the layout as they were
    // written. A serial comes through udev, which leaves nothing unprintable
    // in it, so an escape sequence here is no disk there is -- and refusing it
    // is what keeps the printout from being one.
    for (rest, field) in [
        (
            "pools:\n  - pool: data\n    disks: [\"S1\\e[2J\"]\n",
            "pools.disks",
        ),
        ("layout: \"0e5c\\a\"\n", "layout"),
    ] {
        let Err(error) = Settings::read(&bare(rest)) else {
            panic!("{rest:?} has a control character in it");
        };
        let Error::Unusable { field: named, .. } = &error.error else {
            panic!("{}", atomos_error::said(&error));
        };
        assert_eq!(*named, field);
        // And the refusal itself shows it escaped.
        assert!(
            !error.to_string().chars().any(char::is_control),
            "{}",
            atomos_error::said(&error)
        );
    }
}

#[test]
fn one_disk_in_two_pools_is_refused() {
    // Two pools writing to one disk is the data of both gone, and the file is
    // where that is still free to fix.
    let source = bare(
        "pools:\n  - pool: data\n    disks: [SERIAL1, SERIAL2]\n  \
         - pool: scratch\n    disks: [SERIAL2]\n",
    );
    let Err(error) = Settings::read(&source) else {
        panic!("a disk belongs to one pool");
    };
    assert!(
        error.to_string().contains("\"SERIAL2\""),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        error.to_string().contains("data"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn one_pool_declared_twice_is_refused() {
    let source = bare(
        "pools:\n  - pool: data\n    disks: [SERIAL1]\n  - pool: data\n    disks: [SERIAL2]\n",
    );
    let Err(error) = Settings::read(&source) else {
        panic!("two entries for one pool are the same pool only by coincidence");
    };
    assert!(
        error.to_string().contains("the pool"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_pool_made_of_no_disks_is_refused() {
    let source = bare("pools:\n  - pool: data\n    disks: []\n");
    let Err(error) = Settings::read(&source) else {
        panic!("that is not a pool");
    };
    assert!(
        error.to_string().contains("not a pool"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_field_nobody_knows_is_refused_rather_than_ignored() {
    // An option somebody misspelled is an option that silently does nothing,
    // and on this file that is a binding they think they made. At every
    // depth: `adpot: true` read as `adopt: false` is a pool created over one
    // that was meant to be kept.
    for (source, misspelled) in [
        (bare("tagged: true\n"), "tagged"),
        (
            bare("networks:\n  - network: wan\n    socket: a4:bb:6d:00:1f:01\n    taged: true\n"),
            "taged",
        ),
        (
            bare("pools:\n  - pool: data\n    disks: [S1]\n    adpot: true\n"),
            "adpot",
        ),
    ] {
        let Err(error) = Settings::read(&source) else {
            panic!("{misspelled} is no field of a settings file");
        };
        // Refused at its place, with the keys the table takes, and never
        // by the word written, which may be anything (C-SECRET-1).
        let said = atomos_error::said(&error);
        assert!(said.contains("found an unknown field"), "{said}");
        assert!(!said.contains(misspelled), "{said}");
    }
}

#[test]
fn a_pool_being_adopted_says_so() {
    let source = bare("pools:\n  - pool: data\n    disks: [SERIAL1]\n    adopt: true\n");
    let settings = Settings::read(&source).expect("it reads");
    assert!(settings.pools[0].adopt);
    assert_eq!(
        Settings::read(&settings.written()).expect("again"),
        settings
    );
}

// --- bonds (Q-116) -------------------------------------------------------

/// A bond of two sockets with one network on it, in a mode, or in none.
fn bond_in_mode(mode: &str) -> String {
    bare(&format!(
        "bonds:\n  - name: uplink\n{mode}    sockets: [a4:bb:6d:00:1f:01, a4:bb:6d:00:1f:03]\n\
         networks:\n  - network: wan\n    socket: uplink\n    tagged: false\n{}",
        recorded_on_pci(&["a4:bb:6d:00:1f:01", "a4:bb:6d:00:1f:03"])
    ))
}

#[test]
fn a_bond_is_lacp_unless_it_says_otherwise_and_every_mode_comes_back() {
    let read = Settings::read(&bond_in_mode("")).expect("a bond without a mode");
    assert_eq!(read.bonds[0].mode, Mode::Lacp);
    assert_eq!(read.bond("uplink").map(|bond| bond.sockets.len()), Some(2));
    assert_eq!(read.bond("wan"), None, "a network is no bond");
    for mode in Mode::ALL {
        let read = Settings::read(&bond_in_mode(&format!("    mode: {}\n", mode.word())))
            .unwrap_or_else(|error| panic!("{}: {}", mode.word(), atomos_error::said(&error)));
        assert_eq!(read.bonds[0].mode, mode);
        assert_eq!(Settings::read(&read.written()).expect("again"), read);
    }
    // The kernel's words are the kernel's: only LACP is called otherwise.
    let kernel: Vec<&str> = Mode::ALL.iter().map(|mode| mode.kernel()).collect();
    assert_eq!(
        kernel,
        [
            "802.3ad",
            "active-backup",
            "balance-rr",
            "balance-xor",
            "balance-tlb",
            "balance-alb"
        ]
    );
}

#[test]
fn a_mode_nobody_knows_is_refused_where_it_was_written() {
    let source = bond_in_mode("    mode: 802.3ad\n");
    let error = Settings::read(&source).expect_err("the kernel's word is not the file's");
    assert!(
        error.to_string().contains("bonds.mode"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        error.to_string().contains("lacp, active-backup"),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(
        error.position,
        Some((4, 11)),
        "{}",
        atomos_error::said(&error)
    );
}

/// What reading this refuses with.
fn refused(source: &str) -> String {
    match Settings::read(source) {
        Ok(read) => panic!("read as {read:?}"),
        Err(error) => format!(
            "{} at {:?}",
            error.error,
            error.position.map(|(line, _)| line)
        ),
    }
}

#[test]
fn a_bond_of_one_socket_is_a_socket_and_refused() {
    let said = refused(&bare(
        "bonds:\n  - name: uplink\n    sockets: [a4:bb:6d:00:1f:01]\nnetworks:\n  \
         - network: wan\n    socket: uplink\n    tagged: false\n",
    ));
    assert!(
        said.contains("bundles 1 socket(s)") && said.ends_with("at Some(3)"),
        "{said}"
    );
}

#[test]
fn a_socket_belongs_to_one_bond_and_carries_nothing_else() {
    let in_two = refused(&bare(
        "bonds:\n  - name: one\n    sockets: [a4:bb:6d:00:1f:01, a4:bb:6d:00:1f:02]\n  \
         - name: two\n    sockets: [a4:bb:6d:00:1f:02, a4:bb:6d:00:1f:03]\nnetworks:\n  \
         - network: wan\n    socket: one\n    tagged: false\n  - network: lan\n    \
         socket: two\n    tagged: false\n",
    ));
    assert!(in_two.contains("is in \"one\" and in \"two\""), "{in_two}");
    let and_bound = refused(&bare(
        "bonds:\n  - name: uplink\n    sockets: [a4:bb:6d:00:1f:01, a4:bb:6d:00:1f:03]\n\
         networks:\n  - network: wan\n    socket: uplink\n    tagged: false\n  - network: lan\n    \
         socket: a4:bb:6d:00:1f:03\n    tagged: false\n",
    ));
    assert!(
        and_bound.contains("is in \"uplink\" and in \"lan\""),
        "{and_bound}"
    );
    assert!(
        and_bound.ends_with("at Some(10)"),
        "at the network's socket: {and_bound}"
    );
}

#[test]
fn a_bond_is_named_apart_from_the_networks_and_once() {
    let like_a_network = refused(&bare(
        "bonds:\n  - name: wan\n    sockets: [a4:bb:6d:00:1f:01, a4:bb:6d:00:1f:03]\nnetworks:\n  \
         - network: wan\n    socket: wan\n    tagged: false\n",
    ));
    assert!(
        like_a_network.contains("has the name of a network"),
        "{like_a_network}"
    );
    let twice = refused(&bare(
        "bonds:\n  - name: uplink\n    sockets: [a4:bb:6d:00:1f:01, a4:bb:6d:00:1f:03]\n  \
         - name: uplink\n    sockets: [a4:bb:6d:00:1f:04, a4:bb:6d:00:1f:05]\nnetworks:\n  \
         - network: wan\n    socket: uplink\n    tagged: false\n",
    ));
    assert!(
        twice.contains("the bond \"uplink\" appears twice"),
        "{twice}"
    );
    let unnamed = refused(&bare(
        "bonds:\n  - name: Uplink\n    sockets: [a4:bb:6d:00:1f:01, a4:bb:6d:00:1f:03]\n",
    ));
    assert!(
        unnamed.contains("bonds.name") && unnamed.ends_with("at Some(3)"),
        "{unnamed}"
    );
    let no_socket = refused(&bare(
        "bonds:\n  - name: uplink\n    sockets: [a4:bb:6d:00:1f:01, eth0]\n",
    ));
    assert!(
        no_socket.contains("bonds.sockets") && no_socket.ends_with("at Some(4)"),
        "{no_socket}"
    );
}

#[test]
fn a_bond_nothing_is_on_is_refused() {
    let said = refused(&bare(
        "bonds:\n  - name: uplink\n    sockets: [a4:bb:6d:00:1f:01, a4:bb:6d:00:1f:03]\n",
    ));
    assert!(
        said.contains("carries no network") && said.ends_with("at Some(3)"),
        "{said}"
    );
}

#[test]
fn the_socket_rule_holds_for_a_bond_as_for_a_hardware_address() {
    let tagged_only = Settings::read(&bare(&format!(
        "bonds:\n  - name: uplink\n    sockets: [a4:bb:6d:00:1f:01, a4:bb:6d:00:1f:03]\n\
         networks:\n  - network: guests\n    socket: uplink\n    tagged: true\n{}",
        recorded_on_pci(&["a4:bb:6d:00:1f:01", "a4:bb:6d:00:1f:03"])
    )))
    .expect("what the file alone cannot tell")
    .check_with(&[declared_network("guests", false)])
    .expect_err("the socket rule")
    .to_string();
    assert!(
        tagged_only.contains("the socket uplink carries 1 tagged"),
        "{tagged_only}"
    );
    let read = Settings::read(&bare(&format!(
        "bonds:\n  - name: uplink\n    sockets: [a4:bb:6d:00:1f:01, a4:bb:6d:00:1f:03]\n\
         networks:\n  - network: wan\n    socket: uplink\n    tagged: false\n  \
         - network: guests\n    socket: uplink\n    tagged: true\n{}",
        recorded_on_pci(&["a4:bb:6d:00:1f:01", "a4:bb:6d:00:1f:03"])
    )))
    .expect("a bond with its own network and one tagged on it");
    assert_eq!(read.socket_is_called("uplink"), Some("wan"));
    let neither = refused(&bare(
        "networks:\n  - network: wan\n    socket: uplink\n    tagged: false\n",
    ));
    assert!(
        neither.contains("or the name of a bond under `bonds`"),
        "{neither}"
    );
}

// --- adapters (attack-r13-2) ---------------------------------------------

#[test]
fn an_adapter_is_recorded_with_where_it_was_found_and_comes_back() {
    // Requirement: REQ-NET-888 -- a socket by its hardware address is a
    // card only with where its adapter was found. Technique: round trip,
    // one of each bus. Oracle: the written form read back, and the card
    // each socket names.
    let written = gateway().written();
    for line in [
        "  - adapter: \"a4:bb:6d:00:1f:02\"\n    bus: usb\n    vendor: \"0bda\"\n    product: \
         \"8153\"\n    serial: \"000001\"\n",
        "  - adapter: \"a4:bb:6d:00:1f:01\"\n    bus: pci\n",
    ] {
        assert!(written.contains(line), "{written}");
    }
    let read = Settings::read(&written).expect("it reads what it wrote");
    assert_eq!(
        read.card("a4:bb:6d:00:1f:02").map(|card| card.to_string()),
        Ok("a4:bb:6d:00:1f:02".to_owned())
    );
    assert!(matches!(
        read.card("a4:bb:6d:00:1f:02"),
        Ok(atomos_network_plan::Card::PermanentAddress {
            found: Found::Usb(_),
            ..
        })
    ));
    assert!(matches!(
        read.card("pci-0000:03:00.0"),
        Ok(atomos_network_plan::Card::Path(_))
    ));
    assert!(read.card("a4:bb:6d:00:1f:09").is_err(), "no adapter of it");
    // A device that reports no serial: none written, none read.
    let source = bare(
        "networks:\n  - network: wan\n    socket: a4:bb:6d:00:1f:01\n    tagged: false\n\
         adapters:\n  - adapter: a4:bb:6d:00:1f:01\n    bus: usb\n    vendor: 0bda\n    \
         product: 8153\n",
    );
    let read = Settings::read(&source).expect("an adapter with no serial");
    assert!(
        !read.written().contains("    serial:"),
        "{}",
        read.written()
    );
    assert_eq!(Settings::read(&read.written()).expect("again"), read);
}

#[test]
fn a_socket_by_address_whose_adapter_is_not_recorded_is_refused_at_its_line() {
    // Requirement: REQ-NET-888 -- an address alone is any adapter's that
    // says it. Technique: partition -- a network's socket and a bond's.
    // Oracle: the rule, and the line the socket is written on.
    for (rest, socket, line) in [
        (
            "networks:\n  - network: wan\n    socket: a4:bb:6d:00:1f:01\n    tagged: false\n",
            "a4:bb:6d:00:1f:01",
            4,
        ),
        (
            "bonds:\n  - name: uplink\n    mode: lacp\n    sockets: [pci-0000:03:00.0, \
             a4:bb:6d:00:1f:03]\nnetworks:\n  - network: wan\n    socket: uplink\n    \
             tagged: false\n",
            "a4:bb:6d:00:1f:03",
            5,
        ),
    ] {
        let error = Settings::read(&bare(rest)).expect_err("no adapter recorded");
        assert_eq!(
            error.error,
            Error::Unrecorded {
                socket: socket.to_owned()
            }
        );
        assert_eq!(error.position.map(|(at, _)| at), Some(line), "{rest}");
        assert!(
            error
                .to_string()
                .contains("an address alone is any adapter's"),
            "{}",
            atomos_error::said(&error)
        );
    }
}

#[test]
fn an_adapter_twice_or_named_by_no_socket_is_refused_at_its_entry() {
    // Requirement: REQ-NET-888. Technique: one of each refusal. Oracle:
    // the settings' rules -- each thing once, nothing recorded for
    // nothing -- and the line of the entry.
    let wan = "networks:\n  - network: wan\n    socket: a4:bb:6d:00:1f:01\n    tagged: false\n";
    let twice = bare(&format!(
        "{wan}{}  - adapter: a4:bb:6d:00:1f:01\n    bus: pci\n",
        recorded_on_pci(&["a4:bb:6d:00:1f:01"])
    ));
    let error = Settings::read(&twice).expect_err("one adapter twice");
    assert_eq!(
        error.error,
        Error::Twice {
            what: atomos_settings::Named::Adapter,
            name: "a4:bb:6d:00:1f:01".to_owned()
        }
    );
    assert_eq!(error.position.map(|(at, _)| at), Some(9));
    assert!(
        error.to_string().contains("the adapter"),
        "{}",
        atomos_error::said(&error)
    );
    let idle = bare(&format!(
        "{wan}{}",
        recorded_on_pci(&["a4:bb:6d:00:1f:01", "a4:bb:6d:00:1f:07"])
    ));
    let error = Settings::read(&idle).expect_err("an adapter of nothing");
    assert_eq!(
        error.error,
        Error::IdleAdapter {
            adapter: "a4:bb:6d:00:1f:07".to_owned()
        }
    );
    assert_eq!(error.position.map(|(at, _)| at), Some(9));
}

#[test]
fn an_adapter_s_bus_and_the_keys_beside_it_agree() {
    // Requirement: REQ-NET-888 -- on PCI an adapter is its address; on USB
    // its address, vendor and product, and its serial where it reports
    // one. Technique: decision table -- the bus (pci, usb, another) against
    // each key present or absent and each value well or badly formed.
    // Oracle: the rule, the field each refusal names, and its line.
    let with = |entry: &str| {
        bare(&format!(
            "networks:\n  - network: wan\n    socket: a4:bb:6d:00:1f:01\n    tagged: false\n\
             adapters:\n  - adapter: a4:bb:6d:00:1f:01\n{entry}"
        ))
    };
    for (entry, agrees) in [
        ("    bus: pci\n", true),
        ("    bus: usb\n    vendor: 0bda\n    product: 8153\n", true),
        (
            "    bus: usb\n    vendor: 0bda\n    product: 8153\n    serial: AX-1\n",
            true,
        ),
        ("    bus: pci\n    vendor: 0bda\n", false),
        ("    bus: pci\n    product: 8153\n", false),
        ("    bus: pci\n    serial: AX-1\n", false),
        ("    bus: usb\n    product: 8153\n", false),
        ("    bus: usb\n    vendor: 0bda\n", false),
        ("    bus: usb\n    serial: AX-1\n", false),
    ] {
        let read = Settings::read(&with(entry));
        match (agrees, read) {
            (true, Ok(_)) => {}
            (false, Err(error)) => {
                assert!(
                    matches!(&error.error, Error::AdapterBus { adapter, .. } if adapter == "a4:bb:6d:00:1f:01"),
                    "{entry}: {}",
                    atomos_error::said(&error)
                );
                assert_eq!(error.position.map(|(at, _)| at), Some(7), "{entry}");
            }
            (_, read) => panic!("{entry}: {read:?}"),
        }
    }
    for (entry, field, line) in [
        ("    bus: firewire\n", "adapters.bus", 8),
        (
            "    bus: usb\n    vendor: 0BDA\n    product: 8153\n",
            "adapters.vendor",
            9,
        ),
        (
            "    bus: usb\n    vendor: 0bda\n    product: 815\n",
            "adapters.product",
            10,
        ),
        (
            "    bus: usb\n    vendor: 0bda\n    product: 8153\n    serial: \"a b\"\n",
            "adapters.serial",
            11,
        ),
    ] {
        let error = Settings::read(&with(entry)).expect_err(entry);
        assert!(
            matches!(&error.error, Error::Unusable { field: named, .. } if *named == field),
            "{entry}: {}",
            atomos_error::said(&error)
        );
        assert_eq!(error.position.map(|(at, _)| at), Some(line), "{entry}");
    }
    let error = Settings::read(&bare(
        "adapters:\n  - adapter: A4:BB:6D:00:1F:01\n    bus: pci\n",
    ))
    .expect_err("no address");
    assert!(
        matches!(
            &error.error,
            Error::Unusable {
                field: "adapters.adapter",
                ..
            }
        ),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(error.position.map(|(at, _)| at), Some(3));
}

#[test]
fn an_adapter_is_refused_at_its_own_entry_whatever_another_says_the_same() {
    // Requirement: §6 -- a refusal points at the line it is about. Technique:
    // error guessing -- two entries that say the same refused value, and two
    // of one address whose first writes a key its bus does not take. Oracle:
    // the first entry's line, as the first is refused.
    let error = Settings::read(&bare(
        "adapters:\n  - adapter: a4:bb:6d:00:1f:01\n    bus: usb\n    vendor: 0BDA\n    \
         product: \"8153\"\n  - adapter: a4:bb:6d:00:1f:02\n    bus: usb\n    vendor: 0BDA\n    \
         product: \"8153\"\n",
    ))
    .expect_err("a vendor in capitals");
    assert!(
        matches!(
            &error.error,
            Error::Unusable {
                field: "adapters.vendor",
                ..
            }
        ),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(error.position.map(|(at, _)| at), Some(5));
    let error = Settings::read(&bare(
        "adapters:\n  - adapter: a4:bb:6d:00:1f:01\n    bus: pci\n    vendor: \"0bda\"\n  \
         - adapter: a4:bb:6d:00:1f:01\n    bus: pci\n",
    ))
    .expect_err("a vendor beside pci");
    assert!(
        matches!(&error.error, Error::AdapterBus { .. }),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(error.position.map(|(at, _)| at), Some(3));
}
