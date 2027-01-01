// SPDX-License-Identifier: Apache-2.0

//! A unit whose program says its act done itself (`Kind::Act`, roadmap
//! M24.107): systemd waits for the program's own `READY=1`, said at the
//! act's successful end, and fails the start where the program's command
//! was counted done before it (`Type=notify`, `NotifyAccess=main`,
//! `RemainAfterExit=yes`; systemd 257's `service_sigchld_event`); its one
//! command a program of atomos's own, and nothing beside it. Root that says
//! its act done is root that may open a local socket, held to decision
//! 0327's form: a `/run` of its own that shows the manager's notify socket
//! alone, and a user namespace of its own.

mod common;

use atomos_modulekit::rootfs::Rootfs;
use atomos_modules::systemd::{self, Service};
use atomos_program_manifest::{
    Backoff, Command, Kind, Limits, Network, Patience, ProgramManifest, Restart, Root, User,
};

use common::units::{directives, monthly, plain, unit_of, values_of};

/// A program of atomos's own that says its act done: the minimum's check,
/// as the updates module starts it.
fn acting() -> ProgramManifest {
    ProgramManifest {
        kind: Kind::Act,
        restart: Restart::Never,
        ..plain().program(&atomos_programs::UPDATE, &["floor", "check", "settable"])
    }
}

/// `program` as root's, of the updater's case, which opens no socket of
/// its own (`Root::local_sockets`).
fn as_root(program: ProgramManifest) -> ProgramManifest {
    ProgramManifest {
        user: User::Root(Root::Update),
        ..program
    }
}

/// Why `service` is refused, as the unit module says it.
fn refusal_of(service: &Service) -> String {
    let refused = systemd::install(&mut Rootfs::new(), systemd::ID, service)
        .expect_err("a unit the module refuses");
    atomos_error::said(&refused)
}

/// Verifies: M24.107. Technique: specification-based. Oracle: specification
/// (systemd.service(5), `Type=notify`, `NotifyAccess=`, `RemainAfterExit=`;
/// systemd 257.13 `service_sigchld_event`, service.c:4020-4030).
///
/// The unit waits for the program's word -- from its main process alone,
/// which keeps a start counted done before the word a failure though the
/// unit stays active once it ran --, bounds its start, not its run, and
/// opens the one local socket it tells systemd over, in a network
/// namespace of its own.
#[test]
fn a_unit_whose_program_says_its_act_done_waits_for_its_main_process_and_stays_active() {
    let unit = unit_of(&Service::declared(ProgramManifest {
        limits: Limits {
            time: Some("300s".to_owned()),
            ..Limits::default()
        },
        ..acting()
    }));
    let rendered = directives(&unit);
    for (directive, value) in [
        ("Type", "notify"),
        ("NotifyAccess", "main"),
        ("RemainAfterExit", "yes"),
        ("TimeoutStartSec", "300s"),
        ("RestrictAddressFamilies", "AF_UNIX"),
        ("PrivateNetwork", "yes"),
    ] {
        assert_eq!(
            rendered.get(directive).map(String::as_str),
            Some(value),
            "{directive}: {unit}"
        );
    }
    assert_eq!(
        values_of(&unit, "NotifyAccess"),
        ["main"],
        "said once: {unit}"
    );
    assert!(!rendered.contains_key("RuntimeMaxSec"), "{unit}");
    assert_eq!(
        values_of(&unit, "ExecStart"),
        [format!(
            "{} floor check settable",
            atomos_programs::UPDATE.path
        )],
        "{unit}"
    );
    assert!(values_of(&unit, "ExecStartPre").is_empty(), "{unit}");
    // A program that ends by itself, as a oneshot's (REQ-IMAGE-344).
    assert_eq!(
        values_of(&unit, "UnsetEnvironment"),
        ["JOURNAL_STREAM"],
        "{unit}"
    );
}

/// Verifies: M24.107. Technique: partition. Oracle: decision 0327, points 1
/// and 4, and §12b.
///
/// Root of a case that opens no socket, saying its act done: a local socket
/// alone, behind a `/run` of its own that shows the manager's notify socket
/// and nothing else, in a user namespace of its own and a PID namespace of
/// its own; the same case's oneshot keeps no socket, the machine's `/run`
/// and the machine's users.
#[test]
fn root_that_says_its_act_done_sees_the_notify_socket_alone_of_run_in_namespaces_of_its_own() {
    let unit = unit_of(&Service::declared(as_root(acting())));
    let rendered = directives(&unit);
    for (directive, value) in [
        ("User", "root"),
        ("PrivatePIDs", "yes"),
        ("PrivateUsers", "yes"),
        ("RestrictAddressFamilies", "AF_UNIX"),
        ("PrivateNetwork", "yes"),
        ("KillSignal", "SIGKILL"),
    ] {
        assert_eq!(
            rendered.get(directive).map(String::as_str),
            Some(value),
            "{directive}: {unit}"
        );
    }
    // Beside the baseline's own `/dev/shm`, said after it.
    assert!(
        values_of(&unit, "TemporaryFileSystem").contains(&"/run:noexec"),
        "{unit}"
    );
    assert_eq!(
        values_of(&unit, "BindReadOnlyPaths"),
        ["/run/systemd/notify"],
        "{unit}"
    );
    assert!(values_of(&unit, "BindPaths").is_empty(), "{unit}");
    let oneshot = unit_of(&Service::declared(as_root(ProgramManifest {
        kind: Kind::Standing,
        ..acting()
    })));
    let quiet = directives(&oneshot);
    assert_eq!(
        quiet.get("RestrictAddressFamilies").map(String::as_str),
        Some("none"),
        "{oneshot}"
    );
    for directive in ["PrivateUsers", "NotifyAccess"] {
        assert!(!quiet.contains_key(directive), "{directive}: {oneshot}");
    }
    assert!(
        !values_of(&oneshot, "TemporaryFileSystem").contains(&"/run:noexec"),
        "{oneshot}"
    );
    assert!(
        values_of(&oneshot, "BindReadOnlyPaths").is_empty(),
        "{oneshot}"
    );
}

/// Verifies: M24.107. Technique: error guessing over the unit's commands.
/// Oracle: specification (systemd.service(5): each of `ExecStartPre=`,
/// `ExecStartPost=` and `ExecCondition=` is counted as the start is, and
/// says nothing ready).
///
/// The breakers of the form: a step beside the program, a command before
/// or after its start, one that decides whether it runs, and a program
/// that is not atomos's own -- each refused, naming what it runs.
#[test]
fn a_unit_that_says_its_act_done_runs_one_program_of_atomos_s_own_and_nothing_beside_it() {
    let more = "runs more than its one command: the one command of a unit whose program says \
                so is a program of atomos's own";
    let foreign = "runs a program that is not atomos's own: the one command of a unit whose \
                   program says so is a program of atomos's own";
    let with_steps = Service::declared(ProgramManifest {
        commands: vec![Command::of(&[
            atomos_programs::UPDATE.path,
            "floor",
            "raise",
        ])],
        ..acting()
    });
    let before = Service::declared(ProgramManifest {
        start_before: vec![vec!["/usr/bin/true".to_owned()]],
        ..acting()
    });
    let after = Service::declared(ProgramManifest {
        start_after: vec![vec!["/usr/bin/true".to_owned()]],
        ..acting()
    });
    let mut deciding = Service::declared(acting());
    deciding.run_if = vec![Command::of(&[atomos_programs::UPDATE.path, "marked-good"])];
    let not_its_own = Service::declared(ProgramManifest {
        kind: Kind::Act,
        restart: Restart::Never,
        ..plain()
    });
    // A oneshot's steps alone, the program's word said by none of them.
    let only_steps = Service::declared(ProgramManifest {
        kind: Kind::Act,
        restart: Restart::Never,
        commands: vec![Command::of(&[
            atomos_programs::UPDATE.path,
            "floor",
            "check",
        ])],
        ..ProgramManifest::new("thing", "A thing that runs")
    });
    for (service, said) in [
        (&with_steps, more),
        (&before, more),
        (&after, more),
        (&deciding, more),
        (&not_its_own, foreign),
        (&only_steps, foreign),
    ] {
        let refusal = refusal_of(service);
        assert!(
            refusal.contains(&format!("thing says its act done (Kind::Act), and {said}")),
            "{refusal}"
        );
        assert!(refusal.contains("(roadmap M24.107)"), "{refusal}");
    }
}

/// Verifies: M24.107. Technique: partition. Oracle: §12b and
/// systemd.service(5).
///
/// What the form leaves as every unit whose start is its run has it: root
/// that says its act done reaches no network; its start is bounded by its
/// time limit, never by a patience of its own; and it is never started
/// again after a wait, which would hold what is ordered after it.
#[test]
fn a_unit_that_says_its_act_done_is_held_as_every_unit_whose_start_is_its_run() {
    let reaching = refusal_of(&Service::declared(as_root(
        acting().reaching(Network::Internet),
    )));
    assert!(
        reaching.contains("it runs as root and may open sockets (AF_UNIX AF_INET AF_INET6)"),
        "{reaching}"
    );
    let patient = refusal_of(&Service::declared(ProgramManifest {
        start_patience: Some(Patience::Span("1min")),
        ..acting()
    }));
    assert!(
        patient.contains("a patience of its start is for a unit whose start is not its run"),
        "{patient}"
    );
    let backing = refusal_of(&Service::declared(ProgramManifest {
        restart: Restart::Backing(Backoff {
            status: 75,
            first: "1min",
            steps: 3,
            last: "8min",
        }),
        ..acting()
    }));
    assert!(
        backing.contains("a unit that backs off is up once its program was executed"),
        "{backing}"
    );
}

/// Verifies: M24.107. Technique: error guessing. Oracle: systemd.timer(5)
/// -- a timer starts a unit that is not active; one that stays active after
/// its run (`RemainAfterExit=yes`) is started once and never again.
///
/// A unit whose program says its act done stays active once it ran, so no
/// timer starts it: the units a timer starts need a form without
/// `RemainAfterExit=` first (the review of readinessbyact, finding 3).
#[test]
fn no_timer_starts_a_unit_whose_program_says_its_act_done() {
    let mut rootfs = Rootfs::new();
    let service = Service::declared(acting());
    let refused = systemd::timer(&mut rootfs, systemd::ID, &monthly(&service))
        .expect_err("a timer that starts a unit that stays active is refused");
    let said = atomos_error::said(&refused);
    assert!(said.contains("Kind::Batch"), "{said}");
    assert!(
        rootfs.read("/etc/systemd/system/thing.timer").is_none(),
        "nothing written: {said}"
    );
}
