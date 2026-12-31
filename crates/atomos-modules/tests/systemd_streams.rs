// SPDX-License-Identifier: Apache-2.0

//! How a unit's processes reach the journal: by journald's socket, where
//! systemd names their standard error the journal's stream
//! (`JOURNAL_STREAM`), or by the stream itself, where the unit withholds
//! the variable. journald learns a datagram's unit from its sender's
//! `/proc`, which a process that ended no longer has, and a stream's as it
//! is opened (decision 0256 as amended 2026-12-26): so a unit any of whose
//! processes ends by itself, and one whose errors reach the console as
//! well, withholds it -- held here for every kind, every command beside a
//! program, an instance for one connection, a drop-in that adds a command,
//! and a timer's run.

mod common;

use atomos_modulekit::rootfs::Rootfs;
use atomos_modules::systemd::{self, Accepting, Address, Answers, Changed, Halted, Service};
use atomos_program_manifest::{Command, Failing, Kind, Output, Patience, ProgramManifest, Restart};

use common::units::{BUILDER, monthly, plain, unit_of, variable};

/// The line that withholds the variable naming the stream.
const WITHHELD: &str = "UnsetEnvironment=JOURNAL_STREAM";

/// The lines of `unit` that say why it withholds the variable, and the
/// line that withholds it; nothing where it does not.
fn withholding(unit: &str) -> Vec<&str> {
    unit.lines()
        .filter(|line| line.starts_with("# By its stream") || line.starts_with("UnsetEnvironment="))
        .collect()
}

/// The two lines a unit withholds the variable by, for `why`.
fn withheld_by(why: &str) -> Vec<String> {
    vec![
        format!("# By its stream (decision 0256): {why}."),
        WITHHELD.to_owned(),
    ]
}

/// The template `install` writes for a service that accepts connections.
fn template_of(service: &Service) -> String {
    let mut rootfs = Rootfs::new();
    systemd::install(&mut rootfs, BUILDER, service)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let file = format!("/etc/systemd/system/{}@.service", service.program.name);
    String::from_utf8(
        rootfs
            .read(&file)
            .expect("the template is written")
            .to_vec(),
    )
    .expect("a unit is text")
}

/// The variable is the one systemd names the stream in, and atomos's
/// programs read: one name, which the unit module writes from the journal
/// crate's constant.
#[test]
fn the_variable_withheld_is_the_one_systemd_names_the_stream_in() {
    // systemd.exec(5), "Environment Variables in Spawned Processes".
    assert_eq!(atomos_journal::STREAM, "JOURNAL_STREAM");
}

/// Verifies: REQ-IMAGE-344, M0.472. Technique: equivalence partitioning
/// over the kinds of service, each once: a kind whose program ends by
/// itself, and one whose program serves. Oracle: systemd.service(5)'s
/// `Type=` (a oneshot's start is its run; a batch run, `Type=exec`, ends
/// by itself once its work is done) and decision 0256 as amended
/// 2026-12-26.
#[test]
fn a_unit_whose_program_ends_by_itself_withholds_the_stream_and_one_that_serves_does_not() {
    for kind in [
        Kind::Batch,
        Kind::StandingBatch,
        Kind::Oneshot,
        Kind::Standing,
        Kind::Held,
    ] {
        assert!(kind.ends(), "{kind:?}");
        let unit = unit_of(&Service::declared(ProgramManifest {
            kind,
            restart: Restart::Never,
            ..plain()
        }));
        assert_eq!(
            withholding(&unit),
            withheld_by(
                "its program ends by itself, perhaps before journald has read its last lines"
            ),
            "{kind:?}:\n{unit}"
        );
    }
    for kind in [
        Kind::Simple,
        Kind::Exec,
        Kind::Notify,
        Kind::Holding,
        Kind::Forking,
    ] {
        assert!(!kind.ends(), "{kind:?}");
        // The kinds systemd waits for tried, as the desktop's session is.
        let start_patience = matches!(kind, Kind::Notify | Kind::Holding | Kind::Forking)
            .then_some(Patience::Tried(atomos_modules::tries::TRIED));
        let unit = unit_of(&Service::declared(ProgramManifest {
            kind,
            start_patience,
            ..plain()
        }));
        assert!(withholding(&unit).is_empty(), "{kind:?}:\n{unit}");
    }
}

/// Verifies: REQ-IMAGE-344, M0.472. Technique: equivalence partitioning:
/// the two daemons of atomos's that end once idle, the scan service and
/// the device signer, each as its module declares it. Oracle: decision 0256
/// as amended 2026-12-26 -- a daemon that ends once idle keeps its native
/// lines and their fields for its whole life, its last line's unit left to
/// roadmap M0.206.
#[test]
fn a_daemon_that_ends_once_idle_keeps_its_native_lines() {
    for service in [
        atomos_modules::desktop::scan_service(),
        atomos_modules::signer::service(),
    ] {
        let unit = unit_of(&service);
        assert!(
            unit.contains("ExecStart="),
            "{}:\n{unit}",
            service.program.name
        );
        assert!(
            withholding(&unit).is_empty(),
            "{}:\n{unit}",
            service.program.name
        );
    }
}

/// Verifies: REQ-IMAGE-344, M0.472. Technique: equivalence partitioning
/// over the commands a unit runs beside its program -- what decides
/// whether it runs, before it, after it, after its stop, its reload --
/// each alone beside a program that serves. Oracle: systemd.exec(5): one
/// environment for every process of a unit, so the variable is withheld
/// from all of them.
#[test]
fn a_command_beside_a_serving_program_withholds_the_stream_from_the_unit() {
    let beside = |program: ProgramManifest| unit_of(&Service::declared(program));
    let words = || vec!["/usr/lib/atomos/atomos-node".to_owned(), "x".to_owned()];
    let mut conditioned = Service::declared(plain());
    conditioned.run_if = vec![Command::of(&["/usr/lib/atomos/atomos-node", "x"])];
    let units = [
        unit_of(&conditioned),
        beside(ProgramManifest {
            start_before: vec![words()],
            ..plain()
        }),
        beside(ProgramManifest {
            start_after: vec![words()],
            ..plain()
        }),
        beside(ProgramManifest {
            stop_after: vec![words()],
            ..plain()
        }),
        beside(ProgramManifest {
            reload: words(),
            ..plain()
        }),
    ];
    for unit in units {
        assert_eq!(
            withholding(&unit),
            withheld_by(
                "a command beside its program ends by itself, perhaps before journald has read its last lines"
            ),
            "{unit}"
        );
    }
}

/// Verifies: REQ-IMAGE-344, M0.472. Technique: equivalence partitioning:
/// an instance for one connection that answers over it, and one that says
/// everything to the journal; a serving program whose errors reach the
/// console, and one that halts the machine. Oracle: systemd.socket(5)
/// (`Accept=yes`: an instance for each connection, which ends with it) and
/// journald.conf(5) (the console hears what reaches journald by the
/// stream).
#[test]
fn an_instance_for_one_connection_and_a_unit_that_speaks_to_the_console_withhold_the_stream() {
    for answers in [Answers::OverTheConnection, Answers::InTheJournal] {
        let mut service = Service::declared(plain());
        service.accepting = Some(Accepting {
            at: Address::Port {
                port: 9999,
                per_source: 1,
                interfaces: vec!["lan".to_owned()],
            },
            connections: 2,
            answers,
            together: None,
        });
        let unit = template_of(&service);
        assert_eq!(
            withholding(&unit),
            withheld_by(
                "each instance ends with its connection, perhaps before journald has read its last lines"
            ),
            "{answers:?}:\n{unit}"
        );
    }
    let console = "what it says reaches the console as well, which only the stream reaches";
    let to_the_console = unit_of(&Service::declared(ProgramManifest {
        standard_error: Output::JournalAndConsole,
        ..plain()
    }));
    assert_eq!(
        withholding(&to_the_console),
        withheld_by(console),
        "{to_the_console}"
    );
    let halting = unit_of(&Service {
        // A unit whose failure halts the machine says where the machine
        // says why: on its consoles, here (decision 0269 point 3).
        halted: Some(Halted::OnItsConsoles),
        ..Service::declared(ProgramManifest {
            failing: Failing::Halts,
            kind: Kind::Oneshot,
            restart: Restart::Never,
            ..plain()
        })
    });
    // One reason said, once: the console's, which holds whatever the kind.
    assert_eq!(withholding(&halting), withheld_by(console), "{halting}");
}

/// Verifies: REQ-IMAGE-344, M0.472. Technique: equivalence partitioning
/// over what a drop-in over a package's unit adds: a command before the
/// package's, after it, in place of its stop, after its reload, and none. Oracle: systemd.exec(5)
/// (one environment for every process of the unit the drop-in is read
/// over).
#[test]
fn a_drop_in_that_adds_a_command_withholds_the_stream_and_one_that_adds_none_does_not() {
    let changed = |changed: &Changed<'_>| {
        let mut rootfs = Rootfs::new();
        systemd::change(&mut rootfs, changed)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        String::from_utf8(
            rootfs
                .read(&format!(
                    "/etc/systemd/system/{}.d/{}.conf",
                    changed.unit, changed.name
                ))
                .expect("the drop-in is written")
                .to_vec(),
        )
        .expect("a drop-in is text")
    };
    let none = Changed {
        out_of_memory: None,
        unit: "sshd-keygen.service",
        name: "20-atomos-test",
        layer: None,
        because: &["Kept."],
        description: None,
        requires: &[],
        after: &[],
        bound_to: &[],
        wants: &[],
        part_of: &[],
        start_before: &[],
        start: &[],
        then: &[],
        credentials: &[],
        environment: &[(variable("HOME"), "/run/k")],
        groups: &[],
        stop: &[],
        reloaded: &[],
        reload_cleared: false,
        logs: None,
    };
    let keep: &[&str] = &["/usr/lib/atomos/atomos-keyring", "keep", "k", "/etc/ssh/k"];
    let beside = "a command beside its program ends by itself, perhaps before journald has read its last lines";
    for adding in [
        Changed {
            start_before: &[keep],
            ..none
        },
        Changed {
            then: &[keep],
            ..none
        },
        Changed {
            stop: &[keep],
            ..none
        },
        Changed {
            reloaded: &[keep],
            ..none
        },
    ] {
        let written = changed(&adding);
        assert_eq!(withholding(&written), withheld_by(beside), "{written}");
    }
    let written = changed(&none);
    assert!(withholding(&written).is_empty(), "{written}");
}

/// Verifies: REQ-IMAGE-344, M0.472. Technique: equivalence partitioning
/// over the kinds a timer may start: a run that ends by itself and is over
/// is written with its timer, withholding the stream; a kind that serves
/// until it is stopped, or stays active after its run, is refused, nothing
/// written. Oracle: systemd.timer(5) (a timer starts its unit when it
/// elapses, and a unit still active is not started again) and
/// systemd.service(5) (`RemainAfterExit=`).
#[test]
fn a_timer_starts_a_run_that_ends_by_itself_and_never_one_that_serves() {
    for kind in [Kind::Batch, Kind::Oneshot] {
        let mut rootfs = Rootfs::new();
        let service = Service::declared(ProgramManifest {
            kind,
            restart: Restart::Never,
            ..plain()
        });
        systemd::timer(&mut rootfs, BUILDER, &monthly(&service))
            .unwrap_or_else(|error| panic!("{kind:?}: {}", atomos_error::said(&error)));
        let unit = String::from_utf8(
            rootfs
                .read("/etc/systemd/system/thing.service")
                .expect("the service is written")
                .to_vec(),
        )
        .expect("text");
        assert!(unit.contains(&format!("{WITHHELD}\n")), "{kind:?}:\n{unit}");
    }
    for kind in [
        Kind::Simple,
        Kind::Exec,
        Kind::StandingBatch,
        Kind::Standing,
        Kind::Held,
        Kind::Notify,
        Kind::Holding,
        Kind::Forking,
    ] {
        let mut rootfs = Rootfs::new();
        let service = Service::declared(ProgramManifest {
            kind,
            restart: Restart::Never,
            ..plain()
        });
        let refused = systemd::timer(&mut rootfs, BUILDER, &monthly(&service))
            .expect_err("a timer that starts a kind that stays active is refused");
        let said = atomos_error::said(&refused);
        assert!(said.contains("the thing service"), "{said}");
        assert!(said.contains("Kind::Batch"), "{said}");
        assert!(
            rootfs.read("/etc/systemd/system/thing.service").is_none()
                && rootfs.read("/etc/systemd/system/thing.timer").is_none(),
            "{kind:?}: nothing written"
        );
    }
}
