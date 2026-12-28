// SPDX-License-Identifier: Apache-2.0

//! What systemd does when a service ends or hangs (D-20261224-1434-20): the
//! run after a failure started with the detail of a debug run
//! (`RestartMode=debug`), and every service of atomos's own that runs until
//! it is stopped watched for a sign of life (`WatchdogSec=`), so that a hang
//! is said and the service started again.

mod common;

use atomos_modules::systemd::{self, Accepting, Address, Answers, Service, watched};
use atomos_program_manifest::{
    Backoff, Failing, Kind, Limits, Network, ProgramManifest, Recovery, Restart, Root, User,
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
        // Restarted at a pace without end, never given up: no debug, whose
        // every start's lines would fill the journal in a day.
        (Restart::Recovering(RECOVERY), false, None),
        (Restart::Recovering(RECOVERY), true, Some("direct")),
        (Restart::Persisting(RECOVERY), false, None),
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
        let unit = unit_of(&Service::declared(ProgramManifest { kind, ..manifest() }));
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
