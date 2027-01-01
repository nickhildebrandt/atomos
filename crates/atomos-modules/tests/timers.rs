// SPDX-License-Identifier: Apache-2.0

//! A timed service and a watched one: the timer that starts a service of
//! atomos's own now and then, when it first runs as the machine starts,
//! and the path unit that starts one while another's request is there --
//! each written as systemd reads it, and refused where it cannot be said.

mod common;

use atomos_modulekit::effects::Place;
use atomos_modulekit::rootfs::{Content, Rootfs};
use atomos_modules::systemd::{
    self, Activation, AtBoot, First, Service, Stage, Timer, Watch, Watched,
};
use atomos_program_manifest::ProgramManifest;

use common::units::{BUILDER, directives, monthly, timed, unit_of};

/// Verifies: REQ-BOOT-166, M5.189. Technique: scenario. Oracle:
/// specification (systemd.timer(5)).
#[test]
fn a_timer_starts_its_service_on_the_calendar_spread_and_persistent() {
    let mut rootfs = Rootfs::new();
    let service = timed();
    systemd::timer(&mut rootfs, BUILDER, &monthly(&service)).expect("a writable tree");
    let timer = String::from_utf8(
        rootfs
            .read("/etc/systemd/system/thing.timer")
            .expect("the timer is written")
            .to_vec(),
    )
    .expect("text");
    let said = directives(&timer);
    for (directive, value) in [
        ("Description", "Do the thing every month"),
        ("OnCalendar", "monthly"),
        ("RandomizedDelaySec", "1d"),
        // A start missed while the machine was off is made up once as it
        // boots, from systemd's record of the last one, which a machine with
        // a pool keeps there (`state::TIMERS`, roadmap M24.61).
        ("Persistent", "yes"),
        ("Unit", "thing.service"),
        ("WantedBy", "timers.target"),
    ] {
        assert_eq!(
            said.get(directive).map(String::as_str),
            Some(value),
            "{timer}"
        );
    }
    assert_eq!(
        rootfs
            .entry("/etc/systemd/system/timers.target.wants/thing.timer")
            .map(|entry| &entry.content),
        Some(&Content::Symlink("../thing.timer".to_owned())),
        "enabled, by a link relative to it"
    );
    // And the service written with it, as the service's own unit says it,
    // wanted by no target: started at its date alone.
    assert_eq!(
        rootfs
            .read("/etc/systemd/system/thing.service")
            .expect("the service is written"),
        unit_of(&service).as_bytes(),
    );
    assert_eq!(
        rootfs
            .entries()
            .keys()
            .filter(|path| path.contains(".wants/"))
            .collect::<Vec<_>>(),
        ["etc/systemd/system/timers.target.wants/thing.timer"],
        "the timer alone is enabled"
    );
}

/// Verifies: REQ-STORAGE-354. Technique: decision table over calendars.
/// Oracle: specification (systemd.timer(5)) -- the coordinator's ruling of
/// 2026-12-31 on poolrest's decision 2.
///
/// A timer whose moments are more than an hour apart makes up a start
/// missed while the machine was off (`Persistent=yes`); one that fires every
/// hour or more often does not, as its next moment comes within the hour of
/// the start anyway -- and its stamp in `/var/lib/systemd/timers`, which
/// systemd touches at each moment, would cost the pool a write every hour
/// (measurement 0577).
#[test]
fn only_a_timer_more_than_an_hour_apart_makes_up_a_start_missed_while_off() {
    let service = timed();
    for (calendar, made_up) in [
        ("monthly", true),
        ("daily", true),
        ("weekly", true),
        ("*-*-1/7", true),
        ("Sun *-*-* 03:00:00", true),
        ("*-*-* 04:00:00", true),
        ("*-*-* 0/2:00:00", true),
        ("hourly", false),
        ("minutely", false),
        ("*:0/15", false),
        ("*-*-* *:00:00", false),
        ("*-*-* */1:30", false),
    ] {
        let mut rootfs = Rootfs::new();
        let timer = Timer {
            calendar,
            ..monthly(&service)
        };
        systemd::timer(&mut rootfs, BUILDER, &timer).expect("a writable tree");
        let written = String::from_utf8(
            rootfs
                .read("/etc/systemd/system/thing.timer")
                .expect("the timer is written")
                .to_vec(),
        )
        .expect("text");
        let said = directives(&written);
        assert_eq!(said.get("OnCalendar").map(String::as_str), Some(calendar));
        assert_eq!(
            said.get("Persistent").map(String::as_str),
            made_up.then_some("yes"),
            "{calendar}:\n{written}"
        );
    }
}

/// Verifies: REQ-BOOT-166, M5.189. Technique: partition. Oracle:
/// specification (systemd.timer(5), systemd.special(7)).
#[test]
fn a_timed_service_that_starts_with_the_timers_is_wanted_by_timers_target() {
    // Decision 0207: a calendar timer is ordered after `time-sync.target`
    // and before its service (systemd.timer(5)); `timers.target`, which is
    // reached after them, is what no target of the boot waits for.
    let mut rootfs = Rootfs::new();
    let service = timed();
    systemd::timer(
        &mut rootfs,
        BUILDER,
        &Timer {
            first: First::WithTheTimers("a test's reason"),
            ..monthly(&service)
        },
    )
    .expect("a writable tree");
    let unit = String::from_utf8(
        rootfs
            .read("/etc/systemd/system/thing.service")
            .expect("the service is written")
            .to_vec(),
    )
    .expect("text");
    assert_eq!(
        unit,
        unit_of(&Service {
            activation: Activation {
                at_boot: Some(AtBoot {
                    stage: Stage::Timers,
                    because: "a test's reason",
                }),
                with: Vec::new(),
            },
            ..timed()
        }),
    );
    assert_eq!(
        directives(&unit).get("WantedBy").map(String::as_str),
        Some("timers.target")
    );
    assert_eq!(
        directives(&unit)
            .get(systemd::STARTED_BECAUSE)
            .map(String::as_str),
        Some("a test's reason")
    );
    for (link, unit) in [
        ("timers.target.wants/thing.timer", "../thing.timer"),
        ("timers.target.wants/thing.service", "../thing.service"),
    ] {
        assert_eq!(
            rootfs
                .entry(&format!("/etc/systemd/system/{link}"))
                .map(|entry| &entry.content),
            Some(&Content::Symlink(unit.to_owned())),
            "{link}"
        );
    }
}

/// Verifies: REQ-BOOT-166, M5.189. Technique: partition. Oracle:
/// specification (systemd.timer(5): a timer before its service, a calendar
/// timer after `time-sync.target`).
#[test]
fn a_timed_service_a_target_waits_for_is_refused_with_nothing_written() {
    // A target that wanted it, or that it is ordered before, would wait for
    // its calendar timer, and so for `time-sync.target`: three minutes held
    // at every start of a machine whose clock nothing sets (decision 0207).
    // A unit that is no target, ordered after it, waits for it as it should.
    for (service, held) in [
        (
            Service {
                activation: Activation {
                    at_boot: Some(AtBoot {
                        stage: Stage::MultiUser,
                        because: "a test's reason",
                    }),
                    with: Vec::new(),
                },
                ..timed()
            },
            "multi-user.target",
        ),
        (
            Service {
                before: vec![
                    "other.service".to_owned(),
                    "boot-complete.target".to_owned(),
                ],
                ..timed()
            },
            "boot-complete.target",
        ),
    ] {
        for first in [First::AtItsDate, First::WithTheTimers("a test's reason")] {
            let mut rootfs = Rootfs::new();
            let error = systemd::timer(
                &mut rootfs,
                BUILDER,
                &Timer {
                    first,
                    ..monthly(&service)
                },
            )
            .expect_err("refused");
            assert_eq!(
                error.to_string(),
                format!(
                    "systemd-unit: the thing service, which its timer starts, is wanted by or \
                     ordered before {held}: systemd orders the service after its calendar \
                     timer, and that after time-sync.target, so the target would wait for the \
                     clock to be set (decision 0207); a timed service starts with the timers \
                     instead (First::WithTheTimers)"
                )
            );
            assert!(rootfs.entries().is_empty(), "nothing written for {first:?}");
        }
    }
    let mut rootfs = Rootfs::new();
    systemd::timer(
        &mut rootfs,
        BUILDER,
        &monthly(&Service {
            before: vec!["other.service".to_owned()],
            ..timed()
        }),
    )
    .expect("a unit that is no target may wait for it");
}

#[test]
fn a_timer_that_cannot_be_said_as_it_is_is_refused_with_nothing_written() {
    let service = timed();
    let unnamed = Service::declared(ProgramManifest {
        name: String::new(),
        ..ProgramManifest::clone(&timed().program)
    });
    for timer in [
        Timer {
            calendar: "",
            ..monthly(&service)
        },
        Timer {
            calendar: "monthly\nOnBootSec=1",
            ..monthly(&service)
        },
        Timer {
            description: "Do 100% of the thing",
            ..monthly(&service)
        },
        Timer {
            spread: " ",
            ..monthly(&service)
        },
        monthly(&unnamed),
    ] {
        let mut rootfs = Rootfs::new();
        let Err(error) = systemd::timer(&mut rootfs, BUILDER, &timer) else {
            panic!("{timer:?} should be refused");
        };
        assert!(
            error.to_string().contains("timer"),
            "{}",
            atomos_error::said(&error)
        );
        assert!(rootfs.entries().is_empty(), "nothing written for {timer:?}");
    }
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_timer_that_cannot_be_written_says_which_one() {
    // The same tree a unit cannot be written into: `/etc/systemd` a link,
    // refused rather than followed -- the service, written first, named.
    let mut blocked = Rootfs::new();
    blocked
        .undergo(
            &[],
            vec![(
                "etc/systemd".to_owned(),
                atomos_modulekit::rootfs::Entry::symlink("../run/systemd"),
            )],
        )
        .expect("laid as a package lays it");
    let error = systemd::timer(&mut blocked, BUILDER, &monthly(&timed()))
        .expect_err("nothing can be written");
    assert!(
        error.to_string().contains("thing.service"),
        "{}",
        atomos_error::said(&error)
    );
    // The service written, and a link where its timer goes: the timer named.
    let mut blocked = Rootfs::new();
    blocked
        .undergo(
            &[],
            vec![(
                "etc/systemd/system/thing.timer".to_owned(),
                atomos_modulekit::rootfs::Entry::symlink("../../../run/thing.timer"),
            )],
        )
        .expect("laid as a package lays it");
    let error = systemd::timer(&mut blocked, BUILDER, &monthly(&timed()))
        .expect_err("the timer cannot be written");
    assert!(
        error.to_string().contains("thing.timer"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(blocked.read("/etc/systemd/system/thing.service").is_some());
}

/// A path unit that starts a service while another's request is there.
fn on_settings() -> Watch<'static> {
    Watch {
        service: "thing",
        description: "Do the thing again when its settings change",
        file: "/run/asker/thing",
        watched: Watched::Exists,
        conditions: &[],
        wanted_by: "paths.target",
    }
}

#[test]
fn a_path_unit_starts_its_service_while_its_request_is_there() {
    let mut rootfs = Rootfs::new();
    systemd::watch(&mut rootfs, BUILDER, &on_settings()).expect("a writable tree");
    let unit = String::from_utf8(
        rootfs
            .read("/etc/systemd/system/thing.path")
            .expect("the path unit is written")
            .to_vec(),
    )
    .expect("text");
    let said = directives(&unit);
    for (directive, value) in [
        ("Description", "Do the thing again when its settings change"),
        // Level-triggered: checked again as the service ends, so that a
        // request made while it ran starts it again; a file written while
        // it ran would be missed by `PathChanged=`, which watches nothing
        // then.
        ("PathExists", "/run/asker/thing"),
        ("Unit", "thing.service"),
        ("WantedBy", "paths.target"),
    ] {
        assert_eq!(
            said.get(directive).map(String::as_str),
            Some(value),
            "{unit}"
        );
    }
    assert!(!said.contains_key("PathChanged"), "{unit}");
    assert_eq!(
        rootfs
            .entry("/etc/systemd/system/paths.target.wants/thing.path")
            .map(|entry| &entry.content),
        Some(&Content::Symlink("../thing.path".to_owned())),
        "enabled, by a link relative to it"
    );
}

/// Requirement: archreview-r21 R21-10 -- a service that answers the
/// questions another leaves in a directory runs while one is there, and
/// only where its conditions hold, asked of the path unit itself; started
/// by the one unit that asks. Technique: one representative, every line of
/// the path unit read back. Oracle: systemd.path(5) -- `DirectoryNotEmpty=`
/// is level-triggered and `MakeDirectory=` makes the directory it watches
/// -- and systemd.unit(5): a condition of the path unit keeps it from
/// watching, and a `.wants/` link is what starts it.
#[test]
fn a_path_unit_starts_its_service_while_its_directory_holds_a_request() {
    let mut rootfs = Rootfs::new();
    let watch = Watch {
        service: "answerer",
        description: "Answer the questions left for it",
        file: "/run/asker",
        watched: Watched::HoldsOne,
        conditions: &[
            ("ConditionPathExists", "/dev/ttyS0"),
            ("ConditionKernelCommandLine", "!console=ttyS0"),
        ],
        wanted_by: "asker.service",
    };
    systemd::watch(&mut rootfs, BUILDER, &watch).expect("a writable tree");
    let unit = String::from_utf8(
        rootfs
            .read("/etc/systemd/system/answerer.path")
            .expect("the path unit is written")
            .to_vec(),
    )
    .expect("text");
    let lines: Vec<&str> = unit
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    assert_eq!(
        lines,
        [
            "[Unit]",
            "Description=Answer the questions left for it",
            "ConditionPathExists=/dev/ttyS0",
            "ConditionKernelCommandLine=!console=ttyS0",
            "[Path]",
            "DirectoryNotEmpty=/run/asker",
            "MakeDirectory=yes",
            "Unit=answerer.service",
            "[Install]",
            "WantedBy=asker.service",
        ],
        "{unit}"
    );
    assert_eq!(
        rootfs
            .entry("/etc/systemd/system/asker.service.wants/answerer.path")
            .map(|entry| &entry.content),
        Some(&Content::Symlink("../answerer.path".to_owned())),
        "{unit}"
    );
    assert_eq!(
        systemd::watched_by(&watch),
        [
            Place::path("/etc/systemd/system/answerer.path"),
            Place::path("/etc/systemd/system/asker.service.wants/answerer.path"),
        ],
        "the places declared are the places written"
    );
}

#[test]
fn a_path_unit_that_cannot_be_said_as_it_is_is_refused_with_nothing_written() {
    for watch in [
        Watch {
            service: "",
            ..on_settings()
        },
        Watch {
            description: "Do 100% of the thing",
            ..on_settings()
        },
        Watch {
            file: "/run/asker/thing\nPathExists=/",
            ..on_settings()
        },
        Watch {
            file: "run/asker/thing",
            ..on_settings()
        },
        Watch {
            file: "/run/asker/its thing",
            ..on_settings()
        },
        Watch {
            conditions: &[("PathExists", "/dev/ttyS0")],
            ..on_settings()
        },
        Watch {
            conditions: &[("ConditionPathExists", "/dev/ttyS0\nPathExists=/")],
            ..on_settings()
        },
    ] {
        let mut rootfs = Rootfs::new();
        let Err(error) = systemd::watch(&mut rootfs, BUILDER, &watch) else {
            panic!("{watch:?} should be refused");
        };
        assert!(
            error
                .to_string()
                .contains("is not one line a unit says as it is"),
            "{}",
            atomos_error::said(&error)
        );
        assert!(rootfs.entries().is_empty(), "nothing written for {watch:?}");
    }
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_path_unit_that_cannot_be_written_says_which_one() {
    let mut blocked = Rootfs::new();
    blocked
        .undergo(
            &[],
            vec![(
                "etc/systemd".to_owned(),
                atomos_modulekit::rootfs::Entry::symlink("../run/systemd"),
            )],
        )
        .expect("laid as a package lays it");
    let error =
        systemd::watch(&mut blocked, BUILDER, &on_settings()).expect_err("nothing can be written");
    assert!(
        error.to_string().contains("thing.path"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
#[ignore = "an oracle: needs the pinned systemd-analyze, and the mechanism stage runs it"]
fn systemd_verifies_a_timer_and_the_oneshot_it_starts() {
    // The timer, and the service it names beside it: `systemd-analyze
    // verify` reads the calendar and the time span, and asks that the unit
    // it starts is there and what that runs exists.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-timer-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let directory = temporary.path();
    let mut rootfs = Rootfs::new();
    systemd::timer(&mut rootfs, BUILDER, &monthly(&timed())).expect("a writable tree");
    for name in ["thing.service", "thing.timer"] {
        let unit = rootfs
            .read(&format!("/etc/systemd/system/{name}"))
            .expect("written");
        std::fs::write(directory.join(name), unit).expect("the unit is written");
    }
    let argv = atomos_testkit::systemd::verify(&[
        directory.join("thing.timer"),
        directory.join("thing.service"),
    ]);
    let out = atomos_testkit::run::command(&argv[0])
        .args(&argv[1..])
        .output()
        .expect("unshare runs");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.status.success() && said.trim().is_empty(),
        "systemd-analyze verify:\n{said}"
    );
}
