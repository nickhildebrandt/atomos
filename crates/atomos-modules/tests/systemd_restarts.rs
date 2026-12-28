// SPDX-License-Identifier: Apache-2.0

//! What systemd does when a service ends or hangs (D-20261224-1434-20): the
//! run after a failure started with the detail of a debug run
//! (`RestartMode=debug`), and every service of atomos's own that runs until
//! it is stopped watched for a sign of life (`WatchdogSec=`), so that a hang
//! is said and the service started again.

mod common;

use atomos_modules::systemd::{self, Accepting, Address, Answers, Service, watched};
use atomos_modules::tries::{STOPPED, TRIED};
use atomos_program_manifest::{
    Backoff, Failing, Kind, Limits, Network, Patience, ProgramManifest, Recovery, Restart, Root,
    User,
};

use common::units::{directives, plain, unit_of};

/// A program of atomos's own that runs until it is stopped, watched.
fn manifest() -> ProgramManifest {
    ProgramManifest {
        kind: Kind::Exec,
        watchdog: Some("1min".to_owned()),
        ..ProgramManifest::new("ours", "A service of atomos's own")
            .program(&atomos_programs::TIME, &["serve"])
            .reaching(Network::Unix)
    }
}

/// [`manifest`]'s service.
fn ours() -> Service {
    Service::declared(manifest())
}

const RECOVERY: Recovery = Recovery {
    first: "1s",
    steps: 3,
    last: "1min",
};

/// Requirement: D-20261224-1434-20 item 3 -- the run systemd starts after a
/// failure says more (`RestartMode=debug`, `DEBUG_INVOCATION=1`), where
/// nothing else asks the restart to pass no failed state. Technique: a
/// decision table over every way a service restarts, with and without
/// units it starts as it fails for good. Oracle: `systemd.service(5)`
/// (`RestartMode=`: one of `normal`, `direct`, `debug`; debug is normal's
/// passage through the failed state, direct passes none and starts no
/// `OnFailure=`) and measurement on systemd 257.13 (the progress record of
/// 2026-12-25: a restart after a failure ran with `DEBUG_INVOCATION=1`,
/// the first run without).
#[test]
fn the_run_after_a_failure_is_started_in_debug_unless_a_failure_starts_others() {
    let backoff = Backoff {
        status: 75,
        first: "1min",
        steps: 3,
        last: "8min",
    };
    // (restart, starts others as it fails for good, the mode written)
    let table = [
        (Restart::Never, false, None),
        (Restart::Never, true, None),
        (Restart::OnceABoot, false, None),
        (Restart::OnceABoot, true, Some("direct")),
        (Restart::Backing(backoff), false, None),
        (Restart::Backing(backoff), true, Some("direct")),
        (Restart::Always, false, Some("debug")),
        (Restart::Always, true, Some("direct")),
        (Restart::OnFailure, false, Some("debug")),
        (Restart::OnFailure, true, Some("direct")),
        // A client that restarts alone: its restart restarts no unit bound
        // to it, so never in debug, which would.
        (Restart::OnFailureAfter("1s"), false, Some("direct")),
        (Restart::OnFailureAfter("1s"), true, Some("direct")),
        (Restart::Recovering(RECOVERY), false, Some("debug")),
        (Restart::Recovering(RECOVERY), true, Some("direct")),
        (Restart::Persisting(RECOVERY), false, Some("debug")),
        (Restart::Persisting(RECOVERY), true, Some("direct")),
    ];
    for (restart, others, mode) in table {
        let service = Service {
            on_failure: if others {
                vec!["atomos-consoles.service".to_owned()]
            } else {
                Vec::new()
            },
            ..Service::declared(ProgramManifest {
                kind: Kind::Exec,
                restart,
                ..plain()
            })
        };
        let unit = unit_of(&service);
        assert_eq!(
            directives(&unit).get("RestartMode").map(String::as_str),
            mode,
            "{restart:?}, starting others: {others}\n{unit}"
        );
        assert_eq!(
            unit.matches("RestartMode=").count(),
            usize::from(mode.is_some()),
            "{unit}"
        );
        assert_eq!(
            restart.after_a_failure(),
            matches!(
                restart,
                Restart::Always
                    | Restart::OnFailure
                    | Restart::OnFailureAfter(_)
                    | Restart::Recovering(_)
                    | Restart::Persisting(_)
            )
        );
    }
}

/// Requirement: D-20261224-1434-20 item 1 -- every service of atomos's own
/// that runs until it is stopped is watched for a sign of life, and a
/// service is watched only where it can give one. Technique: equivalence
/// partitioning of `watched` over each condition alone -- the program
/// atomos's or another's, the kind of unit, one instance a connection, a
/// run bound by a time of its own -- and a failure that halts the machine
/// or falls back, which a hang is as any other failure (the coordinator's
/// ruling on servicehangs' review, 2026-12-27: the keyring watched too).
/// Oracle: `systemd.service(5)` (`WatchdogSec=` from the end of the start
/// on; a oneshot's start is its run) and the brief.
#[test]
fn a_service_of_atomos_s_own_that_runs_until_it_is_stopped_is_watched_and_no_other() {
    let of = |program: ProgramManifest| Service::declared(program);
    assert!(watched(&of(ProgramManifest {
        watchdog: None,
        ..manifest()
    })));
    for kind in [
        Kind::Simple,
        Kind::Exec,
        Kind::Notify,
        Kind::Holding,
        Kind::Forking,
    ] {
        assert!(kind.keeps_running(), "{kind:?}");
        assert!(
            watched(&of(ProgramManifest { kind, ..manifest() })),
            "{kind:?}"
        );
    }
    // Named by its path rather than its entry, it is the table's all the
    // same; and one that holds for another is bound in its start alone.
    assert!(watched(&of(
        ProgramManifest::new("ours", "By its path").running(&[atomos_programs::TIME.path, "serve"])
    )));
    assert!(watched(&of(ProgramManifest {
        kind: Kind::Holding,
        limits: Limits {
            time: Some("30s".to_owned()),
            ..Limits::default()
        },
        ..manifest()
    })));
    for failing in [Failing::Said, Failing::Halts, Failing::FallsBack] {
        assert!(
            watched(&of(ProgramManifest {
                failing,
                ..manifest()
            })),
            "{failing:?}"
        );
    }
    for (other, why) in [
        (
            of(ProgramManifest::new("ours", "Another's").running(&["/usr/sbin/unbound"])),
            "a program of another's",
        ),
        (
            of(ProgramManifest::new("ours", "Not in the table")
                .running(&["/usr/lib/atomos/lease-names"])),
            "a file under atomos's directory that is no program of its table",
        ),
        (
            of(ProgramManifest {
                kind: Kind::Oneshot,
                ..manifest()
            }),
            "a run to its end",
        ),
        (
            of(ProgramManifest {
                kind: Kind::Standing,
                ..manifest()
            }),
            "a run to its end that stays active",
        ),
        (
            of(ProgramManifest {
                kind: Kind::Held,
                ..manifest()
            }),
            "a run to its end held while needed",
        ),
        (
            of(ProgramManifest {
                limits: Limits {
                    time: Some("10min".to_owned()),
                    ..Limits::default()
                },
                ..manifest()
            }),
            "a run bound by a time of its own",
        ),
        (
            Service {
                accepting: Some(Accepting {
                    at: Address::Path {
                        path: "/run/atomos-ours/socket".to_owned(),
                        account: "ours".to_owned(),
                    },
                    connections: 1,
                    answers: Answers::InTheJournal,
                    together: None,
                }),
                ..ours()
            },
            "one instance a connection",
        ),
    ] {
        assert!(!watched(&other), "{why}");
    }
}

/// Requirement: D-20261224-1434-20 item 1, by construction -- the unit
/// module installs no service of atomos's own that runs until it is
/// stopped without a watchdog, and writes the one it is given for any kind
/// that keeps running. Technique: the boundary between watched and not,
/// each side installed. Oracle: the unit written, read back.
#[test]
fn an_unwatched_service_of_atomos_s_own_is_refused_and_a_watched_one_is_written() {
    let mut rootfs = atomos_modulekit::rootfs::Rootfs::new();
    let said = systemd::install(
        &mut rootfs,
        systemd::ID,
        &Service::declared(ProgramManifest {
            watchdog: None,
            ..manifest()
        }),
    )
    .expect_err("an unwatched service of atomos's own");
    let said = atomos_error::said(&said);
    assert!(
        said.contains("the ours service") && said.contains("is not watched for a sign of life"),
        "{said}"
    );
    assert!(!rootfs.exists("/etc/systemd/system/ours.service"));
    for kind in [Kind::Simple, Kind::Exec, Kind::Notify] {
        // A unit systemd waits to hear is up is tried its count of times,
        // as every such unit of atomos's is ([`atomos_modules::tries`]).
        let tried = kind == Kind::Notify;
        let unit = unit_of(&Service::declared(ProgramManifest {
            kind,
            start_patience: tried.then_some(Patience::Tried(TRIED)),
            stopped: if tried { STOPPED } else { manifest().stopped },
            ..manifest()
        }));
        let directives = directives(&unit);
        assert_eq!(
            directives.get("WatchdogSec").map(String::as_str),
            Some("1min"),
            "{unit}"
        );
        // Started again after the hang it was killed for, in debug.
        assert_eq!(
            directives.get("RestartMode").map(String::as_str),
            Some("debug")
        );
    }
    // Another's program is not held to it: nothing of it is written.
    let unit = unit_of(&Service::declared(plain()));
    assert!(!unit.contains("WatchdogSec"), "{unit}");
}

/// The decision by which a console's holder is one blocking wait.
const HELD_ALONE: &str = "decision 0293, rule 2";

/// Requirement: the coordinator's ruling of 2026-12-28 on D-20261224-1434-20
/// item 1 -- a unit whose program is one blocking wait, with no loop of its
/// own, is watched for no sign of life only where a decision says so of the
/// case of root's it runs as (today a console's holder, decision 0293, rule
/// 2); a second such unit is refused until it states a decision of its own,
/// and none is watched for a sign it cannot give. Technique: equivalence
/// partitioning over the case it runs as, the decision it names, and a
/// watchdog asked of it; and `watched` of it. Oracle: the ruling, and
/// `systemd.service(5)` (`WatchdogSec=` is told from the service's own
/// loop).
#[test]
fn a_unit_of_one_blocking_wait_is_written_only_by_its_own_decision() {
    // Of atomos's own and running until it is stopped, and watched all the
    // same for nothing: it has no loop to tell from.
    assert!(!watched(&Service::declared(ProgramManifest {
        kind: Kind::Waiting(HELD_ALONE),
        ..manifest()
    })));
    let waiting = |decision: &'static str, user: User| ProgramManifest {
        kind: Kind::Waiting(decision),
        user,
        console: Some(1),
        ..ProgramManifest::new("held", "One blocking wait")
            .program(&atomos_programs::INIT, &["hold-the-console"])
    };
    for (program, said) in [
        (
            waiting("decision 0293, rule 1", User::Root(Root::ConsoleHolder)),
            "states a decision of its own",
        ),
        (
            ProgramManifest {
                console: None,
                ..waiting(HELD_ALONE, User::Root(Root::Power))
            },
            "states a decision of its own",
        ),
        (
            ProgramManifest {
                console: None,
                ..waiting(HELD_ALONE, User::Fixed("held".to_owned()))
            },
            "states a decision of its own",
        ),
        (
            ProgramManifest {
                watchdog: Some("1min".to_owned()),
                ..waiting(HELD_ALONE, User::Root(Root::ConsoleHolder))
            },
            "which a program that is one blocking wait gives nobody",
        ),
    ] {
        let mut rootfs = atomos_modulekit::rootfs::Rootfs::new();
        let refused = systemd::install(&mut rootfs, systemd::ID, &Service::declared(program))
            .expect_err("refused");
        let refused = atomos_error::said(&refused);
        assert!(
            refused.contains("the held service") && refused.contains(said),
            "{refused}"
        );
        assert!(!rootfs.exists("/etc/systemd/system/held.service"));
    }
}

/// Requirement: D-20261224-1434-20 -- on every machine, every service of
/// atomos's own that runs until it is stopped is watched for a sign of life
/// (item 1), and every service systemd starts again after a failure is
/// started then with the detail of a debug run, but where the restart must
/// pass no failed state (item 3). Technique: a decision table over every
/// service unit every example's every machine is written, each row read
/// from the unit's own lines: its restart and its span, `OnFailure=`, its
/// program, its kind and whether it says it is one blocking wait, a time of
/// its own, whether it may open a socket -- a failure that halts the
/// machine watched as well, a hang being a failure (the coordinator's
/// ruling 3 on servicehangs' review, 2026-12-27). Oracle:
/// `systemd.service(5)`, `sd_notify(3)` and the table of programs atomos ships
/// (`atomos_programs::PROGRAMS`), never the unit module's own rule.
#[test]
fn every_service_an_example_writes_is_watched_and_restarted_in_debug_as_its_lines_ask() {
    let mut wrong = Vec::new();
    let mut seen = (0, 0, 0);
    for machine in &common::every_example_machine() {
        let (_, image) = common::example_in(machine, common::with_the_packages_groups());
        let services: Vec<(&str, String)> = image
            .entries()
            .iter()
            .filter_map(|(path, entry)| {
                let unit = path.strip_prefix("etc/systemd/system/")?;
                let atomos_modulekit::rootfs::Content::File(bytes) = &entry.content else {
                    return None;
                };
                (!unit.contains('/') && unit.ends_with(".service") && !unit.ends_with("@.service"))
                    .then(|| (unit, String::from_utf8_lossy(bytes).into_owned()))
            })
            .collect();
        for (unit, text) in &services {
            let line = |directive: &str| {
                text.lines()
                    .filter_map(|line| line.strip_prefix(&format!("{directive}=")))
                    .next_back()
                    .map(str::to_owned)
            };
            let restart = line("Restart");
            let after_a_failure = matches!(restart.as_deref(), Some("always" | "on-failure"));
            let mode = line("RestartMode");
            // Started again after a span of its own alone (`RestartSec=`
            // with no steps): a client whose restart is its own -- the login
            // screen, whose compositor, bound to it, keeps its session.
            let alone = line("RestartSec").is_some() && line("RestartSteps").is_none();
            let starts_others = line("OnFailure").is_some();
            let wanted_mode = match (after_a_failure, starts_others || alone) {
                // A failure a restart answers starts nothing it names, and
                // a restart alone restarts no unit bound to it.
                (true, true) => Some("direct"),
                (true, false) => Some("debug"),
                (false, false) => None,
                // Started again on its own status alone, and starting others
                // as it fails: the unit module's own table holds it
                // (tests/systemd_restarts.rs); no example writes one.
                (false, true) => mode.as_deref(),
            };
            if mode.as_deref() != wanted_mode {
                wrong.push(format!(
                    "{machine}: {unit} restarts {restart:?} and says RestartMode={mode:?}, not \
                     {wanted_mode:?}"
                ));
            }
            seen.0 += usize::from(wanted_mode == Some("debug"));
            let program = line("ExecStart").and_then(|start| {
                start.split_whitespace().next().map(|word| {
                    word.trim_start_matches(['-', '@', ':', '+', '!'])
                        .to_owned()
                })
            });
            let ours = program.as_deref().is_some_and(|program| {
                atomos_programs::PROGRAMS
                    .iter()
                    .any(|ours| ours.path == program)
            });
            let keeps_running = !matches!(line("Type").as_deref(), Some("oneshot"));
            let bound = line("RuntimeMaxSec").is_some();
            // A unit that says its program is one blocking wait, with no
            // loop of its own, is watched for no sign of life -- which is a
            // datagram to systemd's socket (sd_notify(3)), and of such a
            // unit no loop's: today a console's holder alone, which holds a
            // descriptor and may open no socket (decision 0293, rule 2; the
            // coordinator, 2026-12-28). And every holder says so.
            let waits = text
                .lines()
                .any(|line| line.starts_with("# One blocking wait until it is stopped"));
            let silent = line("RestrictAddressFamilies").as_deref() == Some("none");
            let holder = line("ExecStart").as_deref()
                == Some(&*format!(
                    "{} {}",
                    atomos_programs::INIT.path,
                    atomos_init::boot::HOLD_THE_CONSOLE
                ));
            if ours && keeps_running && !bound && (waits || holder) {
                seen.2 += 1;
                if !(waits && holder && silent) || line("WatchdogSec").is_some() {
                    wrong.push(format!(
                        "{machine}: {unit} runs {program:?} until it is stopped (one blocking \
                         wait said: {waits}), and is no console's unwatched holder that may open \
                         no socket"
                    ));
                }
            } else if ours && keeps_running && !bound {
                seen.1 += 1;
                if line("WatchdogSec").is_none() {
                    wrong.push(format!(
                        "{machine}: {unit} runs {program:?} until it is stopped, unwatched"
                    ));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    // The table is empty on no side: services restarted in debug, services
    // of atomos's own watched, and consoles' holders are among what the
    // examples write.
    assert!(seen.0 > 0 && seen.1 > 0 && seen.2 > 0, "{seen:?}");
}
