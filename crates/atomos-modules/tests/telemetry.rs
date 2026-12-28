// SPDX-License-Identifier: Apache-2.0

//! `telemetry` (roadmap M7.5, M7.2): what the build writes for `atomos-node
//! ship-journal` and `ship-metrics`, run against an in-memory image with a
//! stand-in for the sandbox -- and read back by the program's own reader,
//! so that what the build writes is what the program reads. Whether the
//! journal and the metrics arrive is the receiver's to say, on a booted
//! machine.

mod common;

use atomos_config::expectations::{self, Check};
use atomos_config::project::Trust;
use atomos_config::schema::telemetry::{AUTHORITY, METRICS_UNIT, PROGRAM, UNIT};
use atomos_config::schema::vault::GIVE;
use atomos_config::state::{BUFFER, CLOCK, CURSOR, TIMERS};
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sources::Sources;
use atomos_node::program::MEMORY;
use atomos_node::settings::{CREDENTIAL, FILE, PERSISTENT, Settings, VOLATILE};

use common::files::{line, text};
use common::sandboxes::Recording;

/// The project's blocks: its domain, the receiver it names, and the
/// network its machine reaches the receiver over.
const PROJECT: &str = "domain: office.example.com\ntelemetry:\n  to: \
                       https://telemetry.office.example.com:4318\nnetworks:\n  - name: lan\n    \
                       internet: outbound\n";

/// A machine whose vault opens at boot and whose journal is in memory.
const IN_MEMORY: common::Case<'static> = (
    PROJECT,
    "networks:\n  - network: lan\nvault:\n  unlock: passphrase\n",
);

/// The same machine with a pool, which keeps its journal -- and the
/// shipper's cursor beside it.
const KEPT: common::Case<'static> = (
    PROJECT,
    "networks:\n  - network: lan\nvault:\n  unlock: passphrase\npools:\n  - name: data\n    \
     disks: 1\n    mirrored: false\n    datasets:\n      - name: srv\n        path: /srv\n",
);

/// The machine with a pool whose versions are pushed, so that the
/// velocity brake reports its metrics: its project with an administrator,
/// its file with the network its receiver is reached from -- whose range
/// the project writes, as a network the internet is behind says the subnet
/// an inward service is accepted from.
fn pushed() -> (String, String) {
    (
        common::administrators::admitted(&PROJECT.replace(
            "internet: outbound\n",
            "internet: outbound\n    range: 192.168.1.0/24\n",
        )),
        format!("{}updates:\n  reachable_from: [lan]\n", KEPT.1),
    )
}

/// An office's router that ships its journal and routes its network to
/// the internet, so that its firewall's sets are filled from the feeds
/// (decision 0092) and their provider reports what they hold.
const SETS_FILLED: common::Case<'static> = (
    "domain: office.example.com\ntelemetry:\n  to: https://telemetry.office.example.com:4318\n\
     networks:\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: 10\n  - name: external\n    \
     internet: exposed\n",
    "dns:\n  upstream: [9.9.9.9, 149.112.112.112]\nnetworks:\n  - network: lan\n    \
     role: provider\n  - network: external\n    role: consumer\n    address: dhcp\nfirewall:\n  \
     routes:\n    - from: lan\n      to: external\nvault:\n  unlock: passphrase\n",
);

/// Where the unit is written.
fn shipper_unit() -> String {
    format!("/etc/systemd/system/{UNIT}")
}

/// Where the metrics' unit is written.
fn metrics_unit() -> String {
    format!("/etc/systemd/system/{METRICS_UNIT}")
}

#[test]
fn the_program_and_the_build_agree_on_every_name() {
    assert_eq!(PROGRAM, "/usr/lib/atomos/atomos-node");
    assert_eq!(atomos_modules::telemetry::ID.word(), "telemetry");
    // The cursor's directory is the one the state model keeps, by the
    // account that owns it.
    assert_eq!(CURSOR.directory(), atomos_config::schema::telemetry::STATE);
    assert!(CURSOR.kept_by(UNIT));
}

#[test]
fn what_the_build_writes_is_what_the_program_reads() {
    for (source, journal) in [(IN_MEMORY, VOLATILE), (KEPT, PERSISTENT)] {
        let image = common::build_case(source, &Recording::default());
        let read = Settings::read(&text(&image, FILE)).unwrap_or_else(|why| {
            panic!(
                "the program reads its settings: {}",
                atomos_error::said(&why)
            )
        });
        assert_eq!(
            read,
            Settings {
                to: "https://telemetry.office.example.com:4318".to_owned(),
                root: Trust::FILE.to_owned(),
                journal: journal.to_owned(),
                sources: Vec::new(),
            }
        );
        // Every setting is the program's own writer's, under atomos's
        // header, which the reader passes over.
        let written = text(&image, FILE);
        assert!(written.starts_with("# Written by atomos: "), "{written}");
        assert!(written.ends_with(&read.written()), "{written}");
    }
}

#[test]
fn a_receiver_outside_the_domain_is_taken_by_the_authority_the_project_names() {
    // Decision 0122, item 7, as the coordinator ruled it (2026-12-23):
    // a receiver outside the project's domain names its authority, which
    // the build writes as the project wrote it and the settings name as
    // the one the shipper takes the receiver by; one under the domain is
    // taken by the project's root, and no authority of its own is written.
    let authority =
        atomos_vault::authority::Root::made("logs", "example.net", std::time::SystemTime::now())
            .and_then(|root| root.certificate())
            .expect("an authority");
    let indented = authority.replace('\n', "\n    ");
    let indented = format!("    {}\n", indented.trim_end());
    let project = format!(
        "domain: office.example.com\ntelemetry:\n  to: https://logs.example.net:4318\n  \
         authority: |\n{indented}networks:\n  - name: lan\n    internet: outbound\n"
    );
    let image = common::build_case((&project, IN_MEMORY.1), &Recording::default());
    let read = Settings::read(&text(&image, FILE)).unwrap_or_else(|why| {
        panic!(
            "the program reads its settings: {}",
            atomos_error::said(&why)
        )
    });
    assert_eq!(read.to, "https://logs.example.net:4318");
    assert_eq!(read.root, AUTHORITY);
    assert_eq!(text(&image, AUTHORITY), authority);
    let under = common::build_case(IN_MEMORY, &Recording::default());
    assert!(under.read(AUTHORITY).is_none());
}

#[test]
fn the_unit_reads_the_journal_ships_it_and_keeps_its_cursor_beside_it() {
    for (source, journal) in [(IN_MEMORY, VOLATILE), (KEPT, PERSISTENT)] {
        let image = common::build_case(source, &Recording::default());
        let unit = text(&image, &shipper_unit());
        for expected in [
            format!("ExecStart={PROGRAM} ship-journal"),
            format!("LoadCredential={CREDENTIAL}:{GIVE}"),
            "Type=notify".to_owned(),
            "WatchdogSec=3min".to_owned(),
            "Restart=on-failure".to_owned(),
            "StartLimitIntervalSec=0".to_owned(),
            format!("User={}", CURSOR.user),
            format!("Group={}", CURSOR.group),
            "SupplementaryGroups=systemd-journal".to_owned(),
            format!("StateDirectory={}", CURSOR.directory()),
            format!("ReadOnlyPaths={journal}"),
            "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6".to_owned(),
            "Wants=network-online.target".to_owned(),
            "After=systemd-journal-flush.service network-online.target nss-lookup.target \
             atomos-keyring.service"
                .to_owned(),
            "ProtectSystem=strict".to_owned(),
            "CapabilityBoundingSet=".to_owned(),
            // Its memory held to a round's at its largest, in the
            // mebibytes systemd's own suffix writes, as every unit's.
            format!("MemoryMax={}M", MEMORY >> 20),
            "MemoryMax=336M".to_owned(),
        ] {
            assert!(
                unit.lines().any(|written| written == expected),
                "{expected} in:\n{unit}"
            );
        }
        assert!(!unit.contains("DynamicUser"), "{unit}");
        assert!(image.exists(&format!(
            "/etc/systemd/system/multi-user.target.wants/{UNIT}"
        )));
        // Its own account, which owns the cursor from one run to the next.
        assert_eq!(line(&image, "/etc/passwd", CURSOR.user)[0], CURSOR.user);
    }
}

/// The brake's provider, as its one declaration writes it: its socket at
/// the interface the settings name, the metrics' account's alone, and its
/// service an instance a connection, root's as the updater's units are, no
/// network, of `/run` the brake's clocks and the floor's mark alone, its
/// answer over the connection.
fn provider_written(image: &Rootfs) {
    use atomos_config::schema::telemetry::BRAKE;
    let socket = text(image, &format!("/etc/systemd/system/{}.socket", BRAKE.unit));
    for expected in [
        "ListenStream=/run/systemd/report/de.ts13.atomos.Brake".to_owned(),
        "Accept=yes".to_owned(),
        format!("SocketUser={}", BUFFER.user),
        "SocketMode=0600".to_owned(),
    ] {
        assert!(
            socket.lines().any(|written| written == expected),
            "{expected} in:\n{socket}"
        );
    }
    let service = text(
        image,
        &format!("/etc/systemd/system/{}@.service", BRAKE.unit),
    );
    for expected in [
        format!("ExecStart={}", BRAKE.command.join(" ")),
        "StandardInput=socket".to_owned(),
        "StandardOutput=socket".to_owned(),
        "User=root".to_owned(),
        "TemporaryFileSystem=/run".to_owned(),
        format!("BindReadOnlyPaths=-{}", atomos_brake::clock::DIRECTORY),
        format!("BindReadOnlyPaths=-{}", atomos_image::floor::DIRECTORY),
        "PrivateNetwork=yes".to_owned(),
        "TimeoutStartSec=1min".to_owned(),
    ] {
        assert!(
            service.lines().any(|written| written == expected),
            "{expected} in:\n{service}"
        );
    }
}

#[test]
fn a_router_whose_sets_are_filled_reports_what_they_hold() {
    // Decision 0092: the sets' provider where the sets are filled -- its
    // socket at the interface the settings name, its service an instance a
    // connection as the feeds' account, of `/run` the sets' directory alone.
    use atomos_config::schema::telemetry::SETS;
    let image = common::build_case(SETS_FILLED, &Recording::default());
    let read = Settings::read(&text(&image, FILE)).expect("the program reads its settings");
    assert_eq!(read.sources, [SETS.interface]);
    let socket = text(&image, &format!("/etc/systemd/system/{}.socket", SETS.unit));
    assert!(
        socket
            .lines()
            .any(|line| line == format!("ListenStream=/run/systemd/report/{}", SETS.interface)),
        "{socket}"
    );
    let service = text(
        &image,
        &format!("/etc/systemd/system/{}@.service", SETS.unit),
    );
    for expected in [
        format!("ExecStart={}", SETS.command.join(" ")),
        format!("User={}", atomos_config::threats::SETS),
        "TemporaryFileSystem=/run".to_owned(),
        "BindReadOnlyPaths=-/run/atomos-feeds-sets".to_owned(),
        "PrivateNetwork=yes".to_owned(),
    ] {
        assert!(
            service.lines().any(|written| written == expected),
            "{expected} in:\n{service}"
        );
    }
}

/// Verifies: REQ-ARG-17. Technique: partition -- each start line the
/// telemetry module writes for a program of atomos's that no golden copy
/// holds: every provider's service (`PROVIDERS`: the sets' and the
/// brake's) and the metrics shipper's unit. Oracle: specification (each
/// program's own tree reads the words systemd hands it as the command the
/// unit is for).
#[test]
fn every_metrics_start_line_is_read_by_its_program_s_tree() {
    use atomos_config::schema::telemetry::{BRAKE, SETS};
    use atomos_testkit::command_line::{started, unit_commands};
    let started_by = |image: &Rootfs, unit: &str| {
        let written = text(image, &format!("/etc/systemd/system/{unit}"));
        let mut commands =
            unit_commands(&written, "ExecStart").unwrap_or_else(|why| panic!("{why}:\n{written}"));
        assert_eq!(commands.len(), 1, "{written}");
        commands.remove(0).1
    };
    // The sets' provider: `atomos-feeds metrics`.
    let filled = common::build_case(SETS_FILLED, &Recording::default());
    let words = started_by(&filled, &format!("{}@.service", SETS.unit));
    assert_eq!(words, SETS.command);
    let invocation = started(&atomos_feeds::command_line::COMMAND_LINE, &words[1..])
        .unwrap_or_else(|why| panic!("{why}"));
    assert_eq!(
        atomos_feeds::command_line::work(&invocation),
        Some(atomos_feeds::command_line::Work::Metrics),
        "{words:?}"
    );
    // The brake's provider: `atomos-update brake metrics`; and the shipper:
    // `atomos-node ship-metrics`.
    let (project, machine) = pushed();
    let image = common::build_case((project.as_str(), machine.as_str()), &Recording::default());
    let words = started_by(&image, &format!("{}@.service", BRAKE.unit));
    assert_eq!(words, BRAKE.command);
    let invocation = started(&atomos_update::command_line::COMMAND_LINE, &words[1..])
        .unwrap_or_else(|why| panic!("{why}"));
    assert_eq!(
        atomos_update::command_line::mode(&invocation),
        Some(atomos_update::command_line::Mode::BrakeMetrics),
        "{words:?}"
    );
    let words = started_by(&image, METRICS_UNIT);
    assert_eq!(words[0], PROGRAM);
    let invocation = started(&atomos_node::command_line::COMMAND_LINE, &words[1..])
        .unwrap_or_else(|why| panic!("{why}"));
    assert_eq!(
        atomos_node::command_line::role(&invocation),
        Some(atomos_node::command_line::Role::ShipMetrics),
        "{words:?}"
    );
}

#[test]
fn a_machine_with_a_provider_ships_its_metrics_by_a_unit_of_their_own() {
    // The velocity brake reports where versions are pushed (decision
    // 0097): the settings name its interface, its socket listens at it, and
    // the metrics' unit runs as the journal shipper's account, with the
    // internet and a state directory of its own, kept on the pool where the
    // journal is (decision 0094).
    let (project, machine) = pushed();
    let case = (project.as_str(), machine.as_str());
    let image = common::build_case(case, &Recording::default());
    let read = Settings::read(&text(&image, FILE)).expect("the program reads its settings");
    assert_eq!(read.sources, [atomos_brake::metrics::INTERFACE]);
    provider_written(&image);
    let unit = text(&image, &metrics_unit());
    for expected in [
        format!("ExecStart={PROGRAM} ship-metrics"),
        format!("LoadCredential={CREDENTIAL}:{GIVE}"),
        "Type=notify".to_owned(),
        "WatchdogSec=3min".to_owned(),
        "Restart=on-failure".to_owned(),
        format!("User={}", BUFFER.user),
        format!("StateDirectory={}", BUFFER.directory()),
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6".to_owned(),
        "After=network-online.target nss-lookup.target atomos-keyring.service".to_owned(),
        "ProtectSystem=strict".to_owned(),
        "CapabilityBoundingSet=".to_owned(),
    ] {
        assert!(
            unit.lines().any(|written| written == expected),
            "{expected} in:\n{unit}"
        );
    }
    // No journal's group: it reads no journal.
    assert!(!unit.contains("SupplementaryGroups"), "{unit}");
    assert!(image.exists(&format!(
        "/etc/systemd/system/multi-user.target.wants/{METRICS_UNIT}"
    )));
    // The keyring gives both units the machine's own entry.
    let table = text(&image, "/etc/atomos/credentials.d/telemetry");
    let given: Vec<&str> = table
        .lines()
        .filter(|line| !line.starts_with('#'))
        .collect();
    let entry = atomos_config::schema::telemetry::entry(&common::assembled_case(case).name.value);
    assert_eq!(
        given,
        [
            format!("give\t{UNIT}\t{CREDENTIAL}\t{entry}"),
            format!("give\t{METRICS_UNIT}\t{CREDENTIAL}\t{entry}"),
        ]
    );
    // Its buffer kept beside the cursor and the clock every machine keeps,
    // and claimed confined.
    let config = common::assembled_case(case);
    assert_eq!(config.state_places(), [&CURSOR, &CLOCK, &TIMERS, &BUFFER]);
    assert!(BUFFER.kept_by(METRICS_UNIT));
    assert_eq!(
        BUFFER.directory(),
        atomos_config::schema::telemetry::METRICS_STATE
    );
    let claims = expectations::derive(&config);
    let confined = claims
        .iter()
        .find(|claim| claim.id == format!("hardening:confined/{METRICS_UNIT}"))
        .expect("claimed confined");
    assert!(
        matches!(&confined.check, Check::CommandSucceeds { argv } if argv[2] == format!("--threshold={}", atomos_config::expectations::TELEMETRY_METRICS_EXPOSURE)),
        "{confined:?}"
    );
}

#[test]
fn a_machine_without_a_provider_has_no_metrics_unit() {
    for source in [IN_MEMORY, KEPT] {
        let image = common::build_case(source, &Recording::default());
        assert!(!image.exists(&metrics_unit()));
        let config = common::assembled_case(source);
        assert_eq!(
            atomos_config::schema::telemetry::providers(&config),
            Vec::new()
        );
        assert!(!image.exists("/etc/systemd/system/atomos-brake-metrics.socket"));
        assert!(
            !expectations::derive(&config)
                .iter()
                .any(|claim| claim.id.ends_with(METRICS_UNIT)),
            "nothing claimed of a unit not there"
        );
    }
}

#[test]
fn the_cursor_is_kept_on_the_pool_where_the_journal_is_and_in_memory_where_it_is() {
    // Beside the clock's saved time and the timers' records, which every
    // machine keeps (roadmap M24.61).
    let kept = common::assembled_case(KEPT);
    assert_eq!(kept.state_places(), [&CURSOR, &CLOCK, &TIMERS]);
    assert!(kept.journal_pool().is_some());
    let in_memory = common::assembled_case(IN_MEMORY);
    assert!(in_memory.journal_pool().is_none());
    assert_eq!(in_memory.state_places(), [&CLOCK, &TIMERS]);
}

#[test]
fn the_keyring_gives_the_unit_the_machine_s_own_entry_and_nothing_else() {
    let image = common::build_case(IN_MEMORY, &Recording::default());
    let table = text(&image, "/etc/atomos/credentials.d/telemetry");
    let lines: Vec<&str> = table
        .lines()
        .filter(|line| !line.starts_with('#'))
        .collect();
    let name = &common::assembled_case(IN_MEMORY).name.value;
    assert_eq!(
        lines,
        [format!(
            "give\t{UNIT}\t{CREDENTIAL}\t{}",
            atomos_config::schema::telemetry::entry(name)
        )]
    );
    let mode = image
        .entries()
        .get("etc/atomos/credentials.d/telemetry")
        .map(|entry| entry.mode);
    assert_eq!(mode, Some(0o600), "root's alone, as the rest of the table");
}

#[test]
fn the_libraries_the_program_links_are_installed() {
    // Whether the program then starts -- every library it needs in the image
    // -- the build checks of the binary it puts there (`linked.rs` holds
    // the list), and the booted machine runs it; this is the half the
    // module decides.
    let sandbox = Recording::default();
    common::build_case(IN_MEMORY, &sandbox);
    let asked = sandbox.installs();
    let step = asked
        .iter()
        .find(|step| step.iter().any(|word| word == "libzstd1"))
        .expect("the program's libraries asked for");
    for package in ["libssl3t64", "libzstd1", "liblzma5"] {
        assert!(step.contains(&package.to_owned()), "{package} in {step:?}");
    }
}

#[test]
fn a_machine_that_ships_nothing_has_none_of_it() {
    // A project that names no receiver, whose machine then has no vault:
    // nothing would be in it.
    let without_a_receiver = (
        "domain: office.example.com\nnetworks:\n  - name: lan\n    internet: outbound\n",
        "networks:\n  - network: lan\n",
    );
    let image = common::build_case(without_a_receiver, &Recording::default());
    assert!(!image.exists(FILE));
    assert!(!image.exists(&shipper_unit()));
    assert!(!image.exists("/etc/atomos/credentials.d/telemetry"));
    let config = common::assembled_case(without_a_receiver);
    assert!(!config.ships_its_journal());
    assert!(
        !expectations::derive(&config)
            .iter()
            .any(|claim| claim.id.ends_with(UNIT)),
        "nothing claimed of a unit not there"
    );
}

#[test]
fn a_machine_whose_vault_its_tpm_opens_ships_as_any_other() {
    // The TPM opens the vault at boot (decision 0258), and the keyring
    // gives the shipper its certificate from it.
    let machine = format!(
        "target: installation\n{}",
        IN_MEMORY.1.replace("unlock: passphrase", "unlock: tpm")
    );
    let sealed = (PROJECT, machine.as_str());
    let image = common::build_case(sealed, &Recording::default());
    assert!(image.exists(FILE));
    assert!(image.exists(&shipper_unit()));
    assert!(common::assembled_case(sealed).ships_its_journal());
}

#[test]
fn the_unit_is_claimed_confined_and_running() {
    let config = common::assembled_case(IN_MEMORY);
    let claims = expectations::derive(&config);
    let confined = claims
        .iter()
        .find(|claim| claim.id == format!("hardening:confined/{UNIT}"))
        .expect("claimed confined");
    let Check::CommandSucceeds { argv } = &confined.check else {
        panic!("{confined:?}");
    };
    assert_eq!(
        argv[2],
        format!(
            "--threshold={}",
            atomos_config::expectations::TELEMETRY_EXPOSURE
        )
    );
    let running = claims
        .iter()
        .find(|claim| claim.id == format!("hardening:running/{UNIT}"))
        .expect("claimed running");
    assert!(
        matches!(&running.check, Check::CommandOutputContains { needle, .. } if needle == "ActiveState=active"),
        "{running:?}"
    );
}

/// Error guessing on a step the planner does not write: an input missing,
/// a provider no declaration names; and an image whose settings' directory
/// or keyring's table lies behind a link.
#[test]
fn a_step_without_what_it_names_is_refused() {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Module as _;
    use atomos_modulekit::step::Step;
    let sandbox = Recording::default();
    let mut image = common::image();
    let written = atomos_modulekit::written::Written::default();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &sandbox,
        written: &written,
    };
    let step = Step::new(
        atomos_modules::telemetry::ID,
        "Ship the journal",
        atomos_modulekit::limit::Limit::minutes(1),
    )
    .with("to", "https://telemetry.office.example.com")
    .with("journal", VOLATILE);
    let refused = atomos_modules::telemetry::Telemetry
        .run(&step, &mut build)
        .expect_err("no entry");
    let said = atomos_error::said(&refused);
    assert!(said.contains("no entry"), "{said}");
    assert!(said.contains("the planner does not produce"), "{said}");
    // A provider no row of PROVIDERS declares: refused, named.
    let refused = atomos_modules::telemetry::Telemetry
        .run(
            &step
                .clone()
                .with("entry", "telemetry_desk")
                .with("sources", "de.ts13.atomos.Brake de.ts13.atomos.Undeclared"),
            &mut build,
        )
        .expect_err("no such provider");
    let said = atomos_error::said(&refused);
    assert!(
        said.contains(
            "a step naming \"de.ts13.atomos.Undeclared\", which no provider is declared as, which \
             the planner does not produce"
        ),
        "{said}"
    );
    // The settings' directory a link: refused rather than followed, its
    // file named.
    let mut linked = common::image();
    linked.link("/etc/atomos", "../run").expect("a link");
    let mut build = Build {
        image: &mut linked,
        sources: &Sources::new("/nonexistent"),
        sandbox: &sandbox,
        written: &written,
    };
    let refused = atomos_modules::telemetry::Telemetry
        .run(
            &step
                .clone()
                .with("entry", "telemetry_desk")
                .with("sources", ""),
            &mut build,
        )
        .expect_err("a link");
    let said = atomos_error::said(&refused);
    assert!(said.contains(FILE), "{said}");
    // Whole, where the table's directory is a link: refused rather than
    // followed, and said as the part it is.
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &sandbox,
        written: &written,
    };
    build
        .image
        .link("/etc/atomos/credentials.d", "../../run/credentials")
        .expect("a link");
    let refused = atomos_modules::telemetry::Telemetry
        .run(
            &step.with("entry", "telemetry_desk").with("sources", ""),
            &mut build,
        )
        .expect_err("a link");
    let said = atomos_error::said(&refused);
    assert!(said.contains("its part of the keyring's table"), "{said}");
}

#[test]
#[ignore = "an oracle: needs the pinned systemd-analyze, and the mechanism stage runs it"]
fn systemd_analyze_scores_the_unit_under_its_ceiling() {
    // The ceiling the booted machine is held to
    // (`hardening:confined/atomos-node-journal.service`), asked of both
    // shapes the unit takes: the journal in memory, and on the pool -- and
    // of the metrics' unit's (`hardening:confined/atomos-node-metrics.service`),
    // and of each provider's service, which the shipper's reading starts:
    // the brake's, as root, and the sets', as the feeds' account.
    use atomos_config::expectations::{
        TELEMETRY_EXPOSURE, TELEMETRY_METRICS_EXPOSURE, TELEMETRY_PROVIDER_EXPOSURE,
    };
    use atomos_config::schema::telemetry::{BRAKE, SETS};
    let (project, machine) = pushed();
    let brake = format!("{}@.service", BRAKE.unit);
    let brake_instance = format!("{}@0.service", BRAKE.unit);
    let sets = format!("{}@.service", SETS.unit);
    let sets_instance = format!("{}@0.service", SETS.unit);
    for (name, source, (file, unit), (program, ceiling)) in [
        (
            "in-memory",
            IN_MEMORY,
            (UNIT, UNIT),
            (PROGRAM, TELEMETRY_EXPOSURE),
        ),
        ("kept", KEPT, (UNIT, UNIT), (PROGRAM, TELEMETRY_EXPOSURE)),
        (
            "metrics",
            (project.as_str(), machine.as_str()),
            (METRICS_UNIT, METRICS_UNIT),
            (PROGRAM, TELEMETRY_METRICS_EXPOSURE),
        ),
        (
            "brake",
            (project.as_str(), machine.as_str()),
            (brake.as_str(), brake_instance.as_str()),
            (BRAKE.command[0], TELEMETRY_PROVIDER_EXPOSURE),
        ),
        (
            "sets",
            SETS_FILLED,
            (sets.as_str(), sets_instance.as_str()),
            (SETS.command[0], TELEMETRY_PROVIDER_EXPOSURE),
        ),
    ] {
        let image = common::build_case(source, &Recording::default());
        let temporary = tempfile::Builder::new()
            .prefix(&format!("atomos-node-unit-{name}-"))
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the test's own");
        let root = temporary.path();
        let units = root.join("etc/systemd/system");
        std::fs::create_dir_all(&units).expect("made");
        std::fs::write(
            units.join(file),
            text(&image, &format!("/etc/systemd/system/{file}")),
        )
        .expect("the unit");
        let program = root.join(&program[1..]);
        std::fs::create_dir_all(program.parent().expect("a directory")).expect("made");
        std::fs::write(&program, b"").expect("the program");
        let out = atomos_testkit::run::pinned("systemd-analyze")
            .arg("security")
            .arg("--offline=true")
            .arg(format!("--root={}", root.display()))
            .arg(format!("--threshold={ceiling}"))
            .arg(unit)
            .env("LANG", "C")
            .output()
            .expect("unshare runs");
        let said = String::from_utf8_lossy(&out.stdout);
        let score = said
            .lines()
            .find(|line| line.contains("Overall exposure level"))
            .unwrap_or_else(|| panic!("no overall level in:\n{said}"));
        assert!(out.status.success(), "{name}: over {ceiling}: {score}");
        eprintln!("{name}: {score}");
    }
}
