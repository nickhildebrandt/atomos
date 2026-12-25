// SPDX-License-Identifier: Apache-2.0

//! `telemetry` (roadmap M7.5): what the build writes for `atomos-node
//! ship-journal`, run against an in-memory image with a stand-in for the
//! sandbox -- and read back by the program's own reader, so that what the
//! build writes is what the program reads. Whether the journal arrives is
//! the receiver's to say, on a booted machine. And for the project's
//! security receiver (roadmap M7.55), `atomos-node ship-security` in a unit
//! of its own beside it.

mod common;

use atomos_config::expectations::{self, Check};
use atomos_config::project::Trust;
use atomos_config::schema::telemetry::{
    AUTHORITY, PROGRAM, SECURITY_AUTHORITY, SECURITY_UNIT, UNIT,
};
use atomos_config::schema::vault::GIVE;
use atomos_config::state::{CLOCK, CURSOR, TIMERS};
use atomos_modulekit::sources::Sources;
use atomos_node::program::MEMORY;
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
     disks: 1\n    mirrored: false\n    datasets:\n      - name: srv\n        path: /srv\n",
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
        // project's root, the same journal.
        let read = Settings::read(&text(&image, SECURITY_FILE)).unwrap_or_else(|why| {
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
                journal: journal.to_owned(),
            }
        );
        // The journal's shipper is as it was.
        let journal_s = Settings::read(&text(&image, FILE)).expect("read");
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
            format!("ReadOnlyPaths={journal}"),
            format!("MemoryMax={}M", MEMORY >> 20),
            "Description=Ship the machine's security events to the project's security receiver"
                .to_owned(),
        ] {
            assert!(
                unit.lines().any(|written| written == expected),
                "{expected} in:\n{unit}"
            );
        }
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
        atomos_vault::authority::Root::made("siem", "example.net", std::time::SystemTime::now())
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
    let read = Settings::read(&text(&image, SECURITY_FILE)).expect("read");
    assert_eq!(read.to, "https://siem.example.net:6514");
    assert_eq!(read.root, SECURITY_AUTHORITY);
    assert_eq!(text(&image, SECURITY_AUTHORITY), authority);
    // The journal's receiver, under the domain, is still taken by the
    // project's root, and no authority of its own is written.
    assert_eq!(
        Settings::read(&text(&image, FILE)).expect("read").root,
        Trust::FILE
    );
    assert!(image.read(AUTHORITY).is_none());
}

#[test]
fn the_libraries_the_program_links_are_installed() {
    // Whether the program then starts -- every library it needs in the image
    // -- the build checks of the binary it puts there (its crate's
    // `libraries` holds the list), and the booted machine runs it; this is
    // the half the module decides.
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
    let whole = step.with("entry", "telemetry_desk");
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

#[test]
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
fn systemd_analyze_scores_the_unit_under_its_ceiling() {
    // The ceiling the booted machine is held to
    // (`hardening:confined/atomos-node-journal.service`), asked of both
    // shapes the unit takes: the journal in memory, and on the pool.
    use atomos_config::expectations::TELEMETRY_EXPOSURE;
    for (name, source) in [("in-memory", IN_MEMORY), ("kept", KEPT)] {
        let image = common::build_case(source, &Recording::default());
        let temporary = tempfile::Builder::new()
            .prefix(&format!("atomos-node-unit-{name}-"))
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the test's own");
        let root = temporary.path();
        let units = root.join("etc/systemd/system");
        std::fs::create_dir_all(&units).expect("made");
        std::fs::write(units.join(UNIT), text(&image, &shipper_unit())).expect("the unit");
        let program = root.join(&PROGRAM[1..]);
        std::fs::create_dir_all(program.parent().expect("a directory")).expect("made");
        std::fs::write(&program, b"").expect("the program");
        let out = atomos_testkit::run::command("systemd-analyze")
            .arg("security")
            .arg("--offline=true")
            .arg(format!("--root={}", root.display()))
            .arg(format!("--threshold={TELEMETRY_EXPOSURE}"))
            .arg(UNIT)
            .env("LANG", "C")
            .output()
            .expect("systemd-analyze runs");
        let said = String::from_utf8_lossy(&out.stdout);
        let score = said
            .lines()
            .find(|line| line.contains("Overall exposure level"))
            .unwrap_or_else(|| panic!("no overall level in:\n{said}"));
        assert!(
            out.status.success(),
            "{name}: over {TELEMETRY_EXPOSURE}: {score}"
        );
        eprintln!("{name}: {score}");
    }
}
