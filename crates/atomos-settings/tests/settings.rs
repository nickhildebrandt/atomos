// SPDX-License-Identifier: Apache-2.0

//! The file that says which machine this is.
//!
//! What is worth testing here is not that YAML parses. It is the small set of
//! things a file can say that would cost a machine its next boot — two networks
//! arriving untagged on one socket, a disk in two pools, a name the kernel will
//! not take — and the round trip, because this file is written by a program and
//! then read by a person at the worst possible moment.

use atomos_settings::{Bond, Error, Key, Mode, Pool, Settings, Unlocking, Wiring};

/// A machine with one uplink on a bond of two sockets, one internal network,
/// and a guest network tagged on the same socket as the internal one.
fn gateway() -> Settings {
    Settings {
        hostname: "gw01".to_owned(),
        bonds: vec![Bond {
            name: "uplink".to_owned(),
            mode: Mode::Lacp,
            ports: vec![
                "a4:bb:6d:00:1f:01".to_owned(),
                "a4:bb:6d:00:1f:03".to_owned(),
            ],
        }],
        networks: vec![
            Wiring {
                name: "wan".to_owned(),
                port: "uplink".to_owned(),
                tagged: false,
            },
            Wiring {
                name: "private".to_owned(),
                port: "a4:bb:6d:00:1f:02".to_owned(),
                tagged: false,
            },
            Wiring {
                name: "guests".to_owned(),
                port: "a4:bb:6d:00:1f:02".to_owned(),
                tagged: true,
            },
        ],
        storage: vec![Pool {
            pool: "data".to_owned(),
            disks: vec!["S3Z8NB0KA12345".to_owned(), "S3Z8NB0KA67890".to_owned()],
            adopt: false,
        }],
        vault: Unlocking { by: Key::Tpm },
        layout: Some("0e5c1d2b9a7f4e63".to_owned()),
    }
}

/// The smallest thing that is still settings: a machine with a name and a vault.
const BARE: &str = "settings: 1\nhostname: box\nvault:\n  unlock: passphrase\n";

fn bare(rest: &str) -> String {
    format!("settings: 1\nhostname: box\nvault:\n  unlock: tpm\n{rest}")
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
    settings.storage = vec![Pool {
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
fn a_value_cannot_write_a_line_of_its_own() {
    // The reader refuses a control character in a serial, but the writer is
    // handed values by a program, and a newline written raw would be a field
    // the file never had: here, a layout nobody installed against.
    let mut settings = gateway();
    settings.storage[0].disks = vec!["S1\nlayout: forged".to_owned()];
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
        panic!("{error}");
    };
    assert_eq!(
        (*field, value.as_str()),
        ("storage.disks", "S1\nlayout: forged")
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
}

#[test]
fn a_machine_with_nothing_bound_yet_is_still_settings() {
    let settings = Settings::read(BARE).expect("a name and a vault is enough");
    assert_eq!(settings.hostname, "box");
    assert_eq!(settings.networks, Vec::<atomos_settings::Wiring>::new());
    assert_eq!(settings.storage, Vec::<atomos_settings::Pool>::new());
    assert_eq!(settings.vault.by, Key::Passphrase);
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
fn the_port_answers_to_the_name_of_its_untagged_network() {
    // Which is the whole reason the port rule is required: a tagged network's
    // parent is the name the socket was renamed to, and that name is the
    // untagged network on it.
    let settings = gateway();
    assert_eq!(
        settings.port_is_called("a4:bb:6d:00:1f:02"),
        Some("private")
    );
    assert_eq!(settings.port_is_called("a4:bb:6d:00:1f:09"), None);

    let guests = settings
        .networks
        .iter()
        .find(|wiring| wiring.name == "guests")
        .expect("it is bound");
    assert!(guests.tagged);
    assert_eq!(
        settings.port_is_called(&guests.port),
        Some("private"),
        "so the VLAN device hangs off `private`"
    );
}

// --- what is refused ---------------------------------------------------

#[test]
fn a_file_from_a_later_atomos_is_refused_by_number() {
    let Err(error) = Settings::read("settings: 2\nhostname: box\nvault:\n  unlock: tpm\n") else {
        panic!("a version this one does not know is not a version to guess at");
    };
    assert_eq!(error.error, Error::Later { wrote: 2, known: 1 });
    assert_eq!(error.position, Some((1, 11)), "at the version");
    assert!(error.to_string().contains("wrong socket"), "{error}");

    // With a field this one has never heard of, which is what a later version
    // is likely to have: the version is what says so, not the field.
    let Err(error) = Settings::read(
        "settings: 2\nhostname: box\nvault:\n  unlock: tpm\nuplink:\n  backup: lte\n",
    ) else {
        panic!("a version this one does not know is not a version to guess at");
    };
    assert_eq!(error.error, Error::Later { wrote: 2, known: 1 }, "{error}");
}

#[test]
fn an_empty_name_serial_or_layout_is_refused_where_it_was_written() {
    for (rest, named, line) in [
        (
            "storage:\n  - pool: \"\"\n    disks: [a]\n",
            "storage.pool",
            6,
        ),
        (
            "storage:\n  - pool: data\n    disks: [\"\"]\n",
            "storage.disks",
            7,
        ),
        ("layout: \"\"\n", "layout", 5),
    ] {
        let Err(error) = Settings::read(&bare(rest)) else {
            panic!("{named} empty is not a {named}");
        };
        let Error::Unusable { field, .. } = &error.error else {
            panic!("{error}");
        };
        assert_eq!(*field, named);
        assert_eq!(error.position.map(|(at, _)| at), Some(line), "{error}");
    }
}

#[test]
fn a_version_before_the_first_is_not_called_later() {
    let Err(error) = Settings::read("settings: 0\nhostname: box\nvault:\n  unlock: tpm\n") else {
        panic!("no atomos wrote version 0");
    };
    assert_eq!(error.error, Error::Earlier { wrote: 0, known: 1 });
    assert_eq!(error.position, Some((1, 11)), "at the version");
    assert!(!error.to_string().contains("later"), "{error}");
}

#[test]
fn something_that_is_not_a_settings_file_says_so() {
    let Err(error) = Settings::read("this is a shopping list\n") else {
        panic!("that is not settings");
    };
    assert!(matches!(error.error, Error::Unreadable { .. }), "{error}");
}

#[test]
fn yaml_s_grammar_is_said_in_the_terms_the_file_is_written_in() {
    for (written, said) in [
        ("- settings: 1\n", "expected `key: value` lines here"),
        (
            "settings: 1\nhostname: box\nnetworks: [a]\n",
            "expected `key: value` lines here",
        ),
        ("settings: one\n", "a whole number from 0 to 4294967295"),
        (
            "settings: 1\nhostname: box\nnetworks:\n  - name: wan\n    tagged: maybe\n",
            "expected true or false here",
        ),
        (
            "settings: 1\nhostname: box\nnetworks: wan\n",
            "expected a list here",
        ),
        (
            "settings: 1\nhostname: [box\n",
            "expected a single value here",
        ),
        (
            "settings: 1\nhostname:\n",
            "expected a value here, and found none",
        ),
        (
            "settings: 1\nhostname: box\nvault:\n  unlock: tpm\n---\n",
            "multiple found",
        ),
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
    let Err(error) =
        Settings::read("settings: 1\nhostname: box\nhostname: again\nvault:\n  unlock: tpm\n")
    else {
        panic!("a key written twice");
    };
    assert_eq!(error.position, Some((3, 1)), "{error}");
    let said = error.to_string();
    assert!(said.starts_with("3:1: "), "{said}");
    assert!(!said.contains("DuplicateKeyPolicy"), "{said}");
    assert!(!said.contains(" | "), "{said}");
    assert!(!said.contains("at line"), "said once: {said}");
}

#[test]
fn a_way_of_opening_the_vault_that_does_not_exist_is_refused() {
    let Err(error) = Settings::read("settings: 1\nhostname: box\nvault:\n  unlock: hope\n") else {
        panic!("hope is not a key");
    };
    assert!(error.to_string().contains("passphrase, or tpm"), "{error}");
}

#[test]
fn a_name_the_kernel_would_not_take_is_refused() {
    for name in ["", "-gw", "gw-", "GW01", "gw01.office.example.com", "gw_01"] {
        let source = format!("settings: 1\nhostname: \"{name}\"\nvault:\n  unlock: tpm\n");
        let Err(error) = Settings::read(&source) else {
            panic!("{name:?} is not a hostname");
        };
        assert!(error.to_string().contains("hostname"), "{error}");
    }
    // Sixty-three is the label limit, and the limit is the last name that works.
    let source = format!(
        "settings: 1\nhostname: {}\nvault:\n  unlock: tpm\n",
        "a".repeat(63)
    );
    assert!(Settings::read(&source).is_ok());
    let source = format!(
        "settings: 1\nhostname: {}\nvault:\n  unlock: tpm\n",
        "a".repeat(64)
    );
    assert!(Settings::read(&source).is_err());
}

#[test]
fn a_socket_is_named_by_its_hardware_address_or_its_pci_slot() {
    // The slot as udev's ID_PATH has it, which a `.link` file matches with
    // `Path=` (Q-119): the same on every machine of one build.
    for port in ["a4:bb:6d:00:1f:01", "pci-0000:03:00.0", "pci-0001:1f:1f.7"] {
        let source = bare(&format!(
            "networks:\n  - name: wan\n    port: \"{port}\"\n    tagged: false\n"
        ));
        Settings::read(&source).unwrap_or_else(|error| panic!("{port}: {error}"));
        assert!(Settings::is_a_socket(port), "{port}");
    }
    assert!(!Settings::is_a_socket("trunk"), "a bond is no socket");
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
            "networks:\n  - name: wan\n    port: \"{address}\"\n    tagged: false\n"
        ));
        let Err(error) = Settings::read(&source) else {
            panic!("{address:?} is not a hardware address");
        };
        assert!(error.to_string().contains("networks.port"), "{error}");
    }
}

#[test]
fn two_networks_untagged_on_one_socket_are_refused() {
    // Untagged traffic has no tag to tell it apart, so one socket cannot be two
    // networks -- and a file that says so would produce a machine where the
    // firewall's rules are about a device carrying somebody else's traffic.
    let source = bare(
        "networks:\n  - name: wan\n    port: a4:bb:6d:00:1f:01\n    tagged: false\n  \
         - name: private\n    port: a4:bb:6d:00:1f:01\n    tagged: false\n",
    );
    let Err(error) = Settings::read(&source) else {
        panic!("one socket cannot be two networks");
    };
    assert!(error.to_string().contains("both untagged"), "{error}");
    // At the second of the two, which is the one that cannot be.
    let line = source
        .lines()
        .position(|line| line.contains("name: private"))
        .expect("there");
    assert_eq!(
        error.position.map(|(at, _)| at),
        Some(line as u64 + 1),
        "{error}"
    );
}

#[test]
fn a_socket_with_only_tagged_networks_is_refused() {
    // The port rule is required rather than conventional: without an untagged
    // network the socket has no name, and a VLAN device has nothing to sit on.
    let source =
        bare("networks:\n  - name: guests\n    port: a4:bb:6d:00:1f:01\n    tagged: true\n");
    let Err(error) = Settings::read(&source) else {
        panic!("a socket with no network of its own is not wired");
    };
    assert!(
        error.to_string().contains("exactly one untagged"),
        "{error}"
    );
}

#[test]
fn one_network_bound_twice_is_refused() {
    let source = bare(
        "networks:\n  - name: wan\n    port: a4:bb:6d:00:1f:01\n    tagged: false\n  \
         - name: wan\n    port: a4:bb:6d:00:1f:02\n    tagged: false\n",
    );
    let Err(error) = Settings::read(&source) else {
        panic!("a network is on one socket");
    };
    assert!(error.to_string().contains("appears twice"), "{error}");
}

#[test]
fn a_network_with_no_name_is_refused() {
    let source =
        bare("networks:\n  - name: \"\"\n    port: a4:bb:6d:00:1f:01\n    tagged: false\n");
    let Err(error) = Settings::read(&source) else {
        panic!("a binding with no network is a binding to nothing");
    };
    assert!(error.to_string().contains("networks.name"), "{error}");
}

#[test]
fn a_name_no_image_could_have_given_is_refused() {
    // The image declares the names and the settings only bind them, so a name
    // the image's rule refuses is a binding to nothing in any image.
    for (rest, field) in [
        (
            "networks:\n  - name: Private\n    port: a4:bb:6d:00:1f:01\n    tagged: false\n",
            "networks.name",
        ),
        (
            "networks:\n  - name: sixteen_letters_\n    port: a4:bb:6d:00:1f:01\n    \
             tagged: false\n",
            "networks.name",
        ),
        (
            "storage:\n  - pool: my-data\n    disks: [S1]\n",
            "storage.pool",
        ),
    ] {
        let Err(error) = Settings::read(&bare(rest)) else {
            panic!("{rest:?} names nothing an image has");
        };
        let Error::Unusable { field: named, .. } = &error.error else {
            panic!("{error}");
        };
        assert_eq!(*named, field);
        assert!(
            error.to_string().contains("starting with a letter"),
            "{error}"
        );
    }
}

#[test]
fn a_control_character_is_refused_rather_than_printed_back() {
    // `settings check` prints serials and the layout as they were written. A
    // serial comes through udev, which leaves nothing unprintable in it, so an
    // escape sequence here is no disk there is -- and refusing it is what keeps
    // the printout from being one.
    for (rest, field) in [
        (
            "storage:\n  - pool: data\n    disks: [\"S1\\e[2J\"]\n",
            "storage.disks",
        ),
        ("layout: \"0e5c\\a\"\n", "layout"),
    ] {
        let Err(error) = Settings::read(&bare(rest)) else {
            panic!("{rest:?} has a control character in it");
        };
        let Error::Unusable { field: named, .. } = &error.error else {
            panic!("{error}");
        };
        assert_eq!(*named, field);
        // And the refusal itself shows it escaped.
        assert!(
            !error.to_string().chars().any(char::is_control),
            "{error:?}"
        );
    }
}

#[test]
fn one_disk_in_two_pools_is_refused() {
    // Two pools writing to one disk is the data of both gone, and the file is
    // where that is still free to fix.
    let source = bare(
        "storage:\n  - pool: data\n    disks: [SERIAL1, SERIAL2]\n  \
         - pool: scratch\n    disks: [SERIAL2]\n",
    );
    let Err(error) = Settings::read(&source) else {
        panic!("a disk belongs to one pool");
    };
    assert!(error.to_string().contains("\"SERIAL2\""), "{error}");
    assert!(error.to_string().contains("data"), "{error}");
}

#[test]
fn one_pool_declared_twice_is_refused() {
    let source = bare(
        "storage:\n  - pool: data\n    disks: [SERIAL1]\n  - pool: data\n    disks: [SERIAL2]\n",
    );
    let Err(error) = Settings::read(&source) else {
        panic!("two entries for one pool are the same pool only by coincidence");
    };
    assert!(error.to_string().contains("the pool"), "{error}");
}

#[test]
fn a_pool_made_of_no_disks_is_refused() {
    let source = bare("storage:\n  - pool: data\n    disks: []\n");
    let Err(error) = Settings::read(&source) else {
        panic!("that is not a pool");
    };
    assert!(error.to_string().contains("not a pool"), "{error}");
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
            bare("networks:\n  - name: wan\n    port: a4:bb:6d:00:1f:01\n    taged: true\n"),
            "taged",
        ),
        (
            bare("storage:\n  - pool: data\n    disks: [S1]\n    adpot: true\n"),
            "adpot",
        ),
        (
            "settings: 1\nhostname: box\nvault:\n  unlock: tpm\n  pcrs: [7]\n".to_owned(),
            "pcrs",
        ),
    ] {
        let Err(error) = Settings::read(&source) else {
            panic!("{misspelled} is no field of a settings file");
        };
        assert!(error.to_string().contains(misspelled), "{error}");
    }
}

#[test]
fn a_pool_being_adopted_says_so() {
    let source = bare("storage:\n  - pool: data\n    disks: [SERIAL1]\n    adopt: true\n");
    let settings = Settings::read(&source).expect("it reads");
    assert!(settings.storage[0].adopt);
    assert_eq!(
        Settings::read(&settings.written()).expect("again"),
        settings
    );
}

#[test]
fn both_ways_of_opening_a_vault_round_trip() {
    for (word, key) in [("passphrase", Key::Passphrase), ("tpm", Key::Tpm)] {
        let source = format!("settings: 1\nhostname: box\nvault:\n  unlock: {word}\n");
        let settings = Settings::read(&source).expect("it reads");
        assert_eq!(settings.vault.by, key);
        assert_eq!(key.word(), word);
        assert_eq!(
            Settings::read(&settings.written()).expect("again"),
            settings
        );
    }
}

// --- bonds (Q-116) -------------------------------------------------------

/// A bond of two sockets with one network on it, in a mode, or in none.
fn bonded(mode: &str) -> String {
    bare(&format!(
        "bonds:\n  - name: uplink\n{mode}    ports: [a4:bb:6d:00:1f:01, a4:bb:6d:00:1f:03]\n\
         networks:\n  - name: wan\n    port: uplink\n    tagged: false\n"
    ))
}

#[test]
fn a_bond_is_lacp_unless_it_says_otherwise_and_every_mode_comes_back() {
    let read = Settings::read(&bonded("")).expect("a bond without a mode");
    assert_eq!(read.bonds[0].mode, Mode::Lacp);
    assert_eq!(read.bond("uplink").map(|bond| bond.ports.len()), Some(2));
    assert_eq!(read.bond("wan"), None, "a network is no bond");
    for mode in Mode::ALL {
        let read = Settings::read(&bonded(&format!("    mode: {}\n", mode.word())))
            .unwrap_or_else(|error| panic!("{}: {error}", mode.word()));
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
    let source = bonded("    mode: 802.3ad\n");
    let error = Settings::read(&source).expect_err("the kernel's word is not the file's");
    assert!(error.to_string().contains("bonds.mode"), "{error}");
    assert!(error.to_string().contains("lacp, active-backup"), "{error}");
    assert_eq!(error.position, Some((7, 11)), "{error}");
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
        "bonds:\n  - name: uplink\n    ports: [a4:bb:6d:00:1f:01]\nnetworks:\n  - name: wan\n    \
         port: uplink\n    tagged: false\n",
    ));
    assert!(
        said.contains("bundles 1 socket(s)") && said.ends_with("at Some(6)"),
        "{said}"
    );
}

#[test]
fn a_socket_belongs_to_one_bond_and_carries_nothing_else() {
    let in_two = refused(&bare(
        "bonds:\n  - name: one\n    ports: [a4:bb:6d:00:1f:01, a4:bb:6d:00:1f:02]\n  \
         - name: two\n    ports: [a4:bb:6d:00:1f:02, a4:bb:6d:00:1f:03]\nnetworks:\n  \
         - name: wan\n    port: one\n    tagged: false\n  - name: lan\n    port: two\n    \
         tagged: false\n",
    ));
    assert!(in_two.contains("is in \"one\" and in \"two\""), "{in_two}");
    let and_bound = refused(&bare(
        "bonds:\n  - name: uplink\n    ports: [a4:bb:6d:00:1f:01, a4:bb:6d:00:1f:03]\n\
         networks:\n  - name: wan\n    port: uplink\n    tagged: false\n  - name: lan\n    \
         port: a4:bb:6d:00:1f:03\n    tagged: false\n",
    ));
    assert!(
        and_bound.contains("is in \"uplink\" and in \"lan\""),
        "{and_bound}"
    );
    assert!(
        and_bound.ends_with("at Some(13)"),
        "at the network's port: {and_bound}"
    );
}

#[test]
fn a_bond_is_named_apart_from_the_networks_and_once() {
    let like_a_network = refused(&bare(
        "bonds:\n  - name: wan\n    ports: [a4:bb:6d:00:1f:01, a4:bb:6d:00:1f:03]\nnetworks:\n  \
         - name: wan\n    port: wan\n    tagged: false\n",
    ));
    assert!(
        like_a_network.contains("has the name of a network"),
        "{like_a_network}"
    );
    let twice = refused(&bare(
        "bonds:\n  - name: uplink\n    ports: [a4:bb:6d:00:1f:01, a4:bb:6d:00:1f:03]\n  \
         - name: uplink\n    ports: [a4:bb:6d:00:1f:04, a4:bb:6d:00:1f:05]\nnetworks:\n  \
         - name: wan\n    port: uplink\n    tagged: false\n",
    ));
    assert!(
        twice.contains("the bond \"uplink\" appears twice"),
        "{twice}"
    );
    let unnamed = refused(&bare(
        "bonds:\n  - name: Uplink\n    ports: [a4:bb:6d:00:1f:01, a4:bb:6d:00:1f:03]\n",
    ));
    assert!(
        unnamed.contains("bonds.name") && unnamed.ends_with("at Some(6)"),
        "{unnamed}"
    );
    let no_socket = refused(&bare(
        "bonds:\n  - name: uplink\n    ports: [a4:bb:6d:00:1f:01, eth0]\n",
    ));
    assert!(
        no_socket.contains("bonds.ports") && no_socket.ends_with("at Some(7)"),
        "{no_socket}"
    );
}

#[test]
fn a_bond_nothing_is_on_is_refused() {
    let said = refused(&bare(
        "bonds:\n  - name: uplink\n    ports: [a4:bb:6d:00:1f:01, a4:bb:6d:00:1f:03]\n",
    ));
    assert!(
        said.contains("carries no network") && said.ends_with("at Some(6)"),
        "{said}"
    );
}

#[test]
fn the_port_rule_holds_for_a_bond_as_for_a_socket() {
    let tagged_only = refused(&bare(
        "bonds:\n  - name: uplink\n    ports: [a4:bb:6d:00:1f:01, a4:bb:6d:00:1f:03]\n\
         networks:\n  - name: guests\n    port: uplink\n    tagged: true\n",
    ));
    assert!(
        tagged_only.contains("the socket uplink carries 1 tagged"),
        "{tagged_only}"
    );
    let read = Settings::read(&bare(
        "bonds:\n  - name: uplink\n    ports: [a4:bb:6d:00:1f:01, a4:bb:6d:00:1f:03]\n\
         networks:\n  - name: wan\n    port: uplink\n    tagged: false\n  - name: guests\n    \
         port: uplink\n    tagged: true\n",
    ))
    .expect("a bond with its own network and one tagged on it");
    assert_eq!(read.port_is_called("uplink"), Some("wan"));
    let neither = refused(&bare(
        "networks:\n  - name: wan\n    port: uplink\n    tagged: false\n",
    ));
    assert!(
        neither.contains("or the name of a bond under `bonds`"),
        "{neither}"
    );
}
