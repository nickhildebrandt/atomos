// SPDX-License-Identifier: Apache-2.0

//! `telemetry` (roadmap M7.5, M7.2): what the build writes for `atomos-node
//! ship-journal` and `ship-metrics`, run against an in-memory image with a
//! stand-in for the sandbox -- and read back by the program's own reader,
//! so that what the build writes is what the program reads. Whether the
//! journal and the metrics arrive is the receiver's to say, on a booted
//! machine. And for the project's security receiver (roadmap M7.55),
//! `atomos-node ship-security` in a unit of its own beside it.

mod common;

use atomos_config::expectations::{self, Check};
use atomos_config::project::Trust;
use atomos_config::schema::telemetry::{
    AUTHORITY, METRICS_UNIT, PROGRAM, SECURITY_AUTHORITY, SECURITY_UNIT, UNIT,
};
use atomos_config::schema::vault::GIVE;
use atomos_config::state::{BUFFER, CLOCK, CURSOR, TIMERS};
use atomos_http::coding::Coding;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sources::Sources;
use atomos_node::program::MEMORY;
use atomos_node::selection::Withheld;
use atomos_node::settings::{CREDENTIAL, FILE, PERSISTENT, SECURITY_FILE, Settings, VOLATILE};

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
     disks: 1\n    datasets:\n      - name: srv\n        path: /srv\n",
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

/// The project's blocks with a security receiver beside the journal's,
/// under the domain.
const SECURED: &str = "domain: office.example.com\ntelemetry:\n  to: \
                       https://telemetry.office.example.com:4318\n  security:\n    to: \
                       https://siem.office.example.com:4318\nnetworks:\n  - name: lan\n    \
                       internet: outbound\n";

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
        let read = Settings::read(text(&image, FILE).as_bytes()).unwrap_or_else(|why| {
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
                outside: false,
                coding: Coding::Zstd,
                journal: journal.to_owned(),
                sources: Vec::new(),
                // Its address handed by the network's DHCP: a machine that
                // learns networks, whose network programs' lines stay.
                withheld: Withheld::of(
                    [
                        "NetworkManager.service".to_owned(),
                        "wpa_supplicant.service".to_owned(),
                    ],
                    ["NetworkManager".to_owned(), "wpa_supplicant".to_owned()],
                )
                .and_the_kernel()
                .and_the_firewall(atomos_config::filtering::FIREWALL_SAID.map(str::to_owned),),
            }
        );
        // Every setting is the program's own writer's, under atomos's
        // header, which the reader passes over.
        let written = text(&image, FILE);
        assert!(written.starts_with("# Written by atomos: "), "{written}");
        assert!(
            written.ends_with(&read.written().expect("written")),
            "{written}"
        );
    }
}

/// Verifies: REQ-OBSERVE-394. Technique: partition. Oracle:
/// specification -- a machine whose every network the project wrote, its
/// address fixed, learns none, nor does a router, a machine that provides
/// a network other than a `WireGuard` tunnel alone, whose way out its
/// provider hands it on a wire (the coordinator's ruling of 2027-01-01,
/// leasequiet's review, decision 2 (b)); and their settings withhold no
/// unit: their network programs' lines leave them as every system's do.
#[test]
fn a_machine_whose_networks_the_project_wrote_withholds_nothing() {
    let project = PROJECT.replace(
        "internet: outbound\n",
        "internet: outbound\n    range: 192.168.1.0/24\n",
    );
    let fixed = (
        project.as_str(),
        "networks:\n  - network: lan\n    address: 192.168.1.5\n    gateway: \
         192.168.1.1\ndns:\n  upstream: [192.168.1.1, 9.9.9.9]\n  tls_name: none\nvault:\n  unlock: \
         passphrase\n",
    );
    for case in [fixed, SETS_FILLED] {
        let image = common::build_case(case, &Recording::default());
        let read = Settings::read(text(&image, FILE).as_bytes()).expect("the settings");
        assert_eq!(read.withheld, Withheld::default(), "{}", case.1);
        assert!(!text(&image, FILE).contains("withheld"), "{}", case.1);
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
        atomos_pki::authority::Root::made("logs", "example.net", std::time::SystemTime::now())
            .and_then(|root| root.certificate())
            .expect("an authority");
    let indented = authority.replace('\n', "\n    ");
    let indented = format!("    {}\n", indented.trim_end());
    let project = format!(
        "domain: office.example.com\ntelemetry:\n  to: https://logs.example.net:4318\n  \
         authority: |\n{indented}networks:\n  - name: lan\n    internet: outbound\n"
    );
    let image = common::build_case((&project, IN_MEMORY.1), &Recording::default());
    let read = Settings::read(text(&image, FILE).as_bytes()).unwrap_or_else(|why| {
        panic!(
            "the program reads its settings: {}",
            atomos_error::said(&why)
        )
    });
    assert_eq!(read.to, "https://logs.example.net:4318");
    assert_eq!(read.root, AUTHORITY);
    // A server that is not atomos's, asked as every such server is
    // (D-20261227-1555-8).
    assert!(read.outside);
    // Sent gzip, the one coding every receiver of OTLP's takes; the
    // project's own stores are sent Zstandard.
    assert_eq!(read.coding, Coding::Gzip);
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
            // The journal's directory, its settings and its receiver's
            // authority, which only a receiver outside the domain has.
            format!("ReadOnlyPaths={journal} {FILE} -{AUTHORITY}"),
            "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6".to_owned(),
            "After=systemd-journal-flush.service nss-lookup.target".to_owned(),
            // Given its certificate's key by the keyring: the vault opened
            // waited for (Q-499).
            "Requires=atomos-vault-opened.service".to_owned(),
            "After=atomos-vault-opened.service".to_owned(),
            "ConditionPathExists=/run/atomos-keyring/give".to_owned(),
            "ProtectSystem=strict".to_owned(),
            "CapabilityBoundingSet=".to_owned(),
            // Its memory held to a round's at its largest, in the
            // mebibytes systemd's own suffix writes, as every unit's.
            format!("MemoryMax={}M", MEMORY >> 20),
            "MemoryMax=352M".to_owned(),
            // In the base's agent layer (decision 0152).
            "Slice=base-agent.slice".to_owned(),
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
        // In the agent's layer, as the shipper that asks it (decision
        // 0152).
        "Slice=base-agent.slice".to_owned(),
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
    let read =
        Settings::read(text(&image, FILE).as_bytes()).expect("the program reads its settings");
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
/// brake's, which reads its words by hand still) and the metrics
/// shipper's unit. Oracle: specification (each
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
    // The shipper: `atomos-node ship-metrics`.
    let (project, machine) = pushed();
    let image = common::build_case((project.as_str(), machine.as_str()), &Recording::default());
    // The brake's provider, `atomos-update brake metrics`, reads its words
    // by hand still (`tests/started.rs`, `BY_HAND`): its words as written.
    let words = started_by(&image, &format!("{}@.service", BRAKE.unit));
    assert_eq!(words, BRAKE.command);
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
    let read =
        Settings::read(text(&image, FILE).as_bytes()).expect("the program reads its settings");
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
        "After=nss-lookup.target".to_owned(),
        // Given its credential by the keyring: the vault opened waited for
        // (Q-499).
        "Requires=atomos-vault-opened.service".to_owned(),
        "After=atomos-vault-opened.service".to_owned(),
        "ConditionPathExists=/run/atomos-keyring/give".to_owned(),
        "ProtectSystem=strict".to_owned(),
        "CapabilityBoundingSet=".to_owned(),
        // In the agent's layer beside the journal's shipper (decision
        // 0152), so that the readings go out while the workload is flooded.
        "Slice=base-agent.slice".to_owned(),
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
        confined.check == expectations::under_its_ceiling(METRICS_UNIT),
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
fn a_security_receiver_is_shipped_to_by_a_unit_of_its_own_beside_the_journal_s() {
    for (source, journal) in [
        ((SECURED, IN_MEMORY.1), VOLATILE),
        ((SECURED, KEPT.1), PERSISTENT),
    ] {
        let image = common::build_case(source, &Recording::default());
        // Its settings, by the program's own writer: its receiver, the
        // project's root, the same journal -- and gzip, the one coding
        // every receiver of OTLP's takes, a security receiver being a
        // system of its own and none of the project's stores.
        let read = Settings::read(text(&image, SECURITY_FILE).as_bytes()).unwrap_or_else(|why| {
            panic!(
                "the program reads its settings: {}",
                atomos_error::said(&why)
            )
        });
        assert_eq!(
            read,
            Settings {
                to: "https://siem.office.example.com:4318".to_owned(),
                root: Trust::FILE.to_owned(),
                outside: false,
                coding: Coding::Gzip,
                journal: journal.to_owned(),
                sources: Vec::new(),
                // A security event is no line of a program that manages a
                // network: nothing withheld here, though the machine learns
                // its network and its journal's settings withhold.
                withheld: Withheld::default(),
            }
        );
        // The journal's shipper is as it was.
        let journal_s = Settings::read(text(&image, FILE).as_bytes()).expect("read");
        assert_eq!(journal_s.to, "https://telemetry.office.example.com:4318");
        // Its unit: the same program's other command, account, certificate
        // and state directory -- its cursor a file of its own there.
        let unit = text(&image, &format!("/etc/systemd/system/{SECURITY_UNIT}"));
        for expected in [
            format!("ExecStart={PROGRAM} ship-security"),
            format!("LoadCredential={CREDENTIAL}:{GIVE}"),
            "Type=notify".to_owned(),
            format!("User={}", CURSOR.user),
            format!("StateDirectory={}", CURSOR.directory()),
            format!("ReadOnlyPaths={journal} {SECURITY_FILE} -{SECURITY_AUTHORITY}"),
            format!("MemoryMax={}M", MEMORY >> 20),
            "Description=Ship the machine's security events to the project's security receiver"
                .to_owned(),
            // Its own AppArmor profile, enforced (D-20261230-0038-3): no
            // debt row of the hardening claims names it.
            "AppArmorProfile=atomos-node-security".to_owned(),
        ] {
            assert!(
                unit.lines().any(|written| written == expected),
                "{expected} in:\n{unit}"
            );
        }
        assert!(
            atomos_config::expectations::ENFORCED.contains(&SECURITY_UNIT)
                && !atomos_config::expectations::UNPROFILED
                    .iter()
                    .any(|debt| debt.unit == SECURITY_UNIT),
            "{SECURITY_UNIT} runs under its own profile, enforced"
        );
        assert!(image.exists(&format!(
            "/etc/systemd/system/multi-user.target.wants/{SECURITY_UNIT}"
        )));
        // The keyring gives each unit the machine's one certificate.
        let table = text(&image, "/etc/atomos/credentials.d/telemetry");
        let name = &common::assembled_case(source).name.value;
        let entry = atomos_config::schema::telemetry::entry(name);
        let lines: Vec<&str> = table
            .lines()
            .filter(|line| !line.starts_with('#'))
            .collect();
        assert_eq!(
            lines,
            [
                format!("give\t{UNIT}\t{CREDENTIAL}\t{entry}"),
                format!("give\t{SECURITY_UNIT}\t{CREDENTIAL}\t{entry}"),
            ]
        );
    }
    // Without a security receiver, none of it.
    let image = common::build_case(IN_MEMORY, &Recording::default());
    assert!(!image.exists(SECURITY_FILE));
    assert!(!image.exists(&format!("/etc/systemd/system/{SECURITY_UNIT}")));
}

#[test]
fn a_security_receiver_outside_the_domain_is_taken_by_its_own_authority() {
    let authority =
        atomos_pki::authority::Root::made("siem", "example.net", std::time::SystemTime::now())
            .and_then(|root| root.certificate())
            .expect("an authority");
    let indented = authority.replace('\n', "\n      ");
    let indented = format!("      {}\n", indented.trim_end());
    let project = format!(
        "domain: office.example.com\ntelemetry:\n  to: \
         https://telemetry.office.example.com:4318\n  security:\n    to: \
         https://siem.example.net:6514\n    authority: |\n{indented}networks:\n  - name: \
         lan\n    internet: outbound\n"
    );
    let image = common::build_case((&project, IN_MEMORY.1), &Recording::default());
    let read = Settings::read(text(&image, SECURITY_FILE).as_bytes()).expect("read");
    assert_eq!(read.to, "https://siem.example.net:6514");
    assert_eq!(read.root, SECURITY_AUTHORITY);
    assert!(read.outside);
    assert_eq!(read.coding, Coding::Gzip);
    assert_eq!(text(&image, SECURITY_AUTHORITY), authority);
    // The journal's receiver, under the domain, is still taken by the
    // project's root, and no authority of its own is written.
    assert_eq!(
        Settings::read(text(&image, FILE).as_bytes())
            .expect("read")
            .root,
        Trust::FILE
    );
    assert!(image.read(AUTHORITY).is_none());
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
    for package in ["libssl3t64", "libzstd1", "liblzma5", "zlib1g"] {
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
    assert_eq!(confined.check, expectations::under_its_ceiling(UNIT));
    let running = claims
        .iter()
        .find(|claim| claim.id == format!("hardening:running/{UNIT}"))
        .expect("claimed running");
    assert_eq!(
        running.check,
        Check::UnitActive {
            unit: UNIT.to_owned()
        }
    );
}

/// Error guessing on a step the planner does not write: an input missing,
/// a provider no declaration names; and an image whose settings' directory
/// or keyring's table lies behind a link.
#[test]
fn a_step_without_what_it_names_is_refused() {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;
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
    // Every input the planner writes, none of them naming anything.
    let whole = step
        .with("entry", "telemetry_desk")
        .with("sources", "")
        .with("withheld", "")
        .with("withheld_identifiers", "")
        .with("withheld_kernel", "")
        .with("withheld_firewall", "");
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
        .run(&whole, &mut build)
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
        .run(&whole, &mut build)
        .expect_err("a link");
    let said = atomos_error::said(&refused);
    assert!(said.contains("its part of the keyring's table"), "{said}");
    // Whole, where the settings' directory is a link: refused before the
    // shipper's unit is written, which would start with no settings.
    let mut image = common::image();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &sandbox,
        written: &written,
    };
    build
        .image
        .link("/etc/atomos", "../run/atomos")
        .expect("a link");
    let refused = atomos_modules::telemetry::Telemetry
        .run(&whole, &mut build)
        .expect_err("a link");
    let said = atomos_error::said(&refused);
    assert!(said.contains(FILE), "{said}");
    assert!(!image.exists(&format!("/etc/systemd/system/{UNIT}")));
}

/// Error guessing on a step the planner does not write: each input naming
/// what of the journal stays on the machine missing in turn, and a word of
/// the kernel's lines no planner says.
#[test]
fn a_step_without_what_it_withholds_is_refused() {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;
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
    // No programs withheld said, not even none: refused, named.
    let refused = atomos_modules::telemetry::Telemetry
        .run(
            &step
                .clone()
                .with("entry", "telemetry_desk")
                .with("sources", ""),
            &mut build,
        )
        .expect_err("no units withheld");
    let said = atomos_error::said(&refused);
    assert!(said.contains("a step with no withheld in it"), "{said}");
    let refused = atomos_modules::telemetry::Telemetry
        .run(
            &step
                .clone()
                .with("entry", "telemetry_desk")
                .with("sources", "")
                .with("withheld", ""),
            &mut build,
        )
        .expect_err("no names withheld");
    let said = atomos_error::said(&refused);
    assert!(
        said.contains("a step with no withheld_identifiers in it"),
        "{said}"
    );
    let named = step
        .clone()
        .with("entry", "telemetry_desk")
        .with("sources", "")
        .with("withheld", "")
        .with("withheld_identifiers", "");
    let refused = atomos_modules::telemetry::Telemetry
        .run(&named, &mut build)
        .expect_err("nothing said of the kernel");
    let said = atomos_error::said(&refused);
    assert!(
        said.contains("a step with no withheld_kernel in it"),
        "{said}"
    );
    // A word of the kernel's lines the planner never says: refused, named.
    let refused = atomos_modules::telemetry::Telemetry
        .run(
            &named.clone().with("withheld_kernel", "everything"),
            &mut build,
        )
        .expect_err("no such word");
    let said = atomos_error::said(&refused);
    assert!(
        said.contains(
            "a step saying \"everything\" of the kernel's lines, which the planner does not \
             produce"
        ),
        "{said}"
    );
    // Nothing said of the firewall's lines, not even none: refused, named.
    let refused = atomos_modules::telemetry::Telemetry
        .run(&named.with("withheld_kernel", ""), &mut build)
        .expect_err("nothing said of the firewall");
    let said = atomos_error::said(&refused);
    assert!(
        said.contains("a step with no withheld_firewall in it"),
        "{said}"
    );
}

/// Verifies: M4.9, decision 0411. Technique: model equality with the
/// program's own places. Oracle: `atomos_node::status::readings::Places`.
///
/// The status agent's unit lets it read what the program opens -- the
/// time service's record's directory and the kernel's power supplies, each
/// with `-` -- and the device tree the supplies' links lead to, where its
/// profile, enforced, judges the read; nothing else.
#[test]
fn the_status_agent_s_unit_reads_what_the_agent_opens() {
    let read = atomos_node::status::readings::Places::machine().read();
    assert_eq!(
        atomos_modules::telemetry::status_unit().program.readable,
        [
            format!("-{}", read[0].display()),
            format!("-{}", read[1].display()),
            atomos_modules::subsystem::DEVICE_TREE.to_owned(),
        ]
    );
}
