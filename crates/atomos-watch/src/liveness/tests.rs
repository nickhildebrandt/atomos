// SPDX-License-Identifier: Apache-2.0

//! The judging of the jobs' liveness as a pure function over readings:
//! each cause an item, each pass none, without a machine. The oracle is
//! decision 0147 as decision 0412 point 3 amends it ("a job whose last good
//! run is older than twice its period is a date item") and the brief
//! jobsalive's items 1 and 2 with its addenda (assurance-r5, -r6).

use std::collections::BTreeMap;

use atomos_ci::liveness::ends::{End, Said};
use atomos_ci::liveness::reading::{Reading, Seen, Unit};
use atomos_ci::liveness::results::{Landed, Produced, record_of};
use atomos_ci::schedule::{JOBS, Place};
use jiff::{SignedDuration, Timestamp};

use super::{Judged, PROGRAM, RELEASE, Taken, judged};

const CODE: &str = "c0dec0dec0dec0dec0dec0dec0dec0dec0dec0dec0dec0dec0dec0dec0dec0de";

fn now() -> Timestamp {
    "2026-12-31T06:00:00Z".parse().expect("a moment")
}

fn ago(hours: i64) -> Timestamp {
    now()
        .checked_sub(SignedDuration::from_hours(hours))
        .expect("a moment")
}

/// The revision every good campaign of the fixture fuzzed: `develop`'s
/// newest.
const LANDED: &str = "0123abcd";

/// `develop`'s line: [`LANDED`], two hours ago.
fn line() -> Vec<Landed> {
    vec![Landed {
        commit: format!("{LANDED}{}", "0".repeat(32)),
        at: ago(2),
    }]
}

fn installed() -> Unit {
    Unit {
        load: "loaded".to_owned(),
        enabled: "enabled".to_owned(),
        active: "inactive".to_owned(),
        result: "success".to_owned(),
        restarts: 0,
    }
}

fn timer() -> Unit {
    Unit {
        active: "active".to_owned(),
        result: "-".to_owned(),
        ..installed()
    }
}

fn end(at: Timestamp, result: &str) -> End {
    End {
        at,
        result: result.to_owned(),
        exit: if result == "signal" {
            "killed"
        } else {
            "exited"
        }
        .to_owned(),
        status: if result == "signal" { "TERM" } else { "0" }.to_owned(),
        invocation: None,
        said: Said::Nothing,
    }
}

/// A job installed and good an hour ago.
fn good(job: &str) -> Seen {
    Seen {
        job: job.to_owned(),
        service: installed(),
        timer: timer(),
        good: Some(ago(1)),
        ended: Some(end(ago(1), "success")),
        produced: if record_of(job).is_some() {
            Produced {
                newest: Some((ago(1), "it did its work".to_owned())),
                good: Some((ago(1), LANDED.to_owned())),
            }
        } else {
            Produced::default()
        },
    }
}

/// A job not installed.
fn absent(job: &str) -> Seen {
    Seen {
        job: job.to_owned(),
        service: Unit::absent(),
        timer: Unit::absent(),
        good: None,
        ended: None,
        produced: Produced::default(),
    }
}

/// `machine`'s reading of an hour ago, every job of `places` installed and
/// good, every other absent; `changed` changes one job's.
fn reading(machine: &str, places: &[Place], changed: &dyn Fn(&mut Seen)) -> Reading {
    Reading {
        machine: machine.to_owned(),
        read: ago(1),
        code: CODE.to_owned(),
        jobs: JOBS
            .iter()
            .map(|job| {
                let mut seen = if places.contains(&job.place) {
                    good(job.name)
                } else {
                    absent(job.name)
                };
                changed(&mut seen);
                seen
            })
            .collect(),
    }
}

/// The router's VM's own reading and build4's and build22's, everything
/// where its place says and good: `changed` applied to each.
fn machines(changed: &dyn Fn(&str, &mut Seen)) -> Vec<Taken> {
    let one = |machine: &str, places: &[Place], watching: bool| Taken {
        reading: reading(machine, places, &|seen| changed(machine, seen)),
        watching,
    };
    vec![
        one("router", &[Place::RouterVm], true),
        one(
            "atomos-build4",
            &[
                Place::ReleaseVm,
                Place::GateMachines,
                Place::IdleBuildMachines,
            ],
            false,
        ),
        one(
            "atomos-build22",
            &[Place::GuardVm, Place::GateMachines],
            false,
        ),
    ]
}

/// What the judging found, each item as `machine job: what`.
fn said(judged: &Judged) -> Vec<String> {
    judged
        .found
        .iter()
        .map(|found| {
            assert_eq!(found.key.release, RELEASE);
            format!(
                "{} {}: {}",
                found.key.directory, found.key.upstream, found.what
            )
        })
        .collect()
}

fn judged_of(taken: &[Taken]) -> Vec<String> {
    said(&judged(taken, &BTreeMap::new(), CODE, &line(), now()))
}

/// Verifies: REQ-CI-6242. Technique: the pass -- every job where its place
/// says, installed, its timer enabled and active, good within its period:
/// no item, of any job or machine; an event's job and the test laptop's
/// are judged by no reading.
#[test]
fn jobs_where_their_places_say_and_good_are_no_item() {
    assert_eq!(judged_of(&machines(&|_, _| {})), Vec::<String>::new());
}

/// Verifies: REQ-CI-6242. Technique: cause by cause, each alone over the
/// passing readings: not installed where the place says; run where it
/// does not; the idle class on no machine; a named machine not read; a
/// timer not installed, disabled, inactive; a failed service.
#[test]
fn each_way_a_job_is_not_where_it_should_run_is_an_item() {
    let only = |machine: &'static str, job: &'static str, change: fn(&mut Seen)| {
        judged_of(&machines(&move |at, seen| {
            if at == machine && seen.job == job {
                change(seen);
            }
        }))
    };
    let missing = only("router", "sanitizers", |seen| *seen = absent("sanitizers"));
    assert_eq!(
        missing,
        [
            "router sanitizers: it is not installed on router, where its place is: the router's \
          VM (atomos-sanitizers.service not found)"
        ]
    );
    let missing = only("atomos-build22", "advisory-snapshot", |seen| {
        *seen = absent("advisory-snapshot");
    });
    assert_eq!(missing.len(), 1);
    assert!(missing[0].starts_with("atomos-build22 advisory-snapshot: it is not installed"));
    // Sanitizers on build4 as well: a declared place and a running one that
    // differ (assurance-r6).
    let elsewhere = only("atomos-build4", "sanitizers", |seen| {
        *seen = good("sanitizers");
    });
    assert_eq!(
        elsewhere,
        [
            "atomos-build4 sanitizers: it runs on atomos-build4, which is not its place: the \
          router's VM"
        ]
    );
    let nowhere = only("atomos-build4", "mutation", |seen| {
        *seen = absent("mutation");
    });
    assert_eq!(nowhere.len(), 1);
    assert!(
        nowhere[0].starts_with(
            "every-machine-read mutation: it is installed on no machine read (atomos-build4, \
             atomos-build22)"
        ),
        "{nowhere:?}"
    );
    // The watch's own machine, the router's VM, holds the router's jobs
    // alone: a gate machine's job installed there -- the advisory snapshot
    // an earlier install left (acts-r21) -- or the idle class's is an item
    // of its own, and neither is owed there.
    for (job, place) in [
        ("advisory-snapshot", Place::GateMachines),
        ("mutation", Place::IdleBuildMachines),
    ] {
        let there = judged_of(&machines(&move |at, seen| {
            if at == "router" && seen.job == job {
                *seen = good(job);
            }
        }));
        assert_eq!(
            there,
            [format!(
                "router {job}: it runs on router, which is not its place: {}",
                place.said()
            )]
        );
    }
    let unread = judged_of(&machines(&|_, _| {})[..1]);
    assert!(
        unread.contains(
            &"atomos-build4 budgets-judged: no reading of atomos-build4's jobs is pulled beside the \
              watch's state, so whether it runs there, its place, is not known"
                .to_owned()
        ),
        "{unread:?}"
    );
    for (change, what) in [
        (
            (|seen: &mut Seen| seen.timer = Unit::absent()) as fn(&mut Seen),
            "its timer atomos-budgets-judged.timer is not installed",
        ),
        (
            |seen: &mut Seen| seen.timer.enabled = "disabled".to_owned(),
            "its timer atomos-budgets-judged.timer is disabled",
        ),
        (
            |seen: &mut Seen| seen.timer.active = "inactive".to_owned(),
            "its timer atomos-budgets-judged.timer is inactive",
        ),
        (
            |seen: &mut Seen| {
                seen.service.active = "failed".to_owned();
                seen.service.result = "start-limit-hit".to_owned();
            },
            "its service failed, systemd's result start-limit-hit",
        ),
    ] {
        assert_eq!(
            only("atomos-build4", "budgets-judged", change),
            [format!("atomos-build4 budgets-judged: {what}")]
        );
    }
}

/// Verifies: REQ-CI-6242. Technique: scenario -- the watch's own machine's
/// reading alone, no gate machine's pulled or kept. Oracle: the review of
/// the fix rounds, finding 1: every job of the gate machines and of the idle
/// class an item saying where it runs is not known; without it, none is
/// said and the brief's first failure is silent again.
#[test]
fn a_gate_machine_s_job_with_no_gate_machine_read_is_an_item() {
    let unread = judged_of(&machines(&|_, _| {})[..1]);
    for job in JOBS.iter().filter(|job| {
        job.schedule.period().is_some()
            && matches!(job.place, Place::GateMachines | Place::IdleBuildMachines)
    }) {
        assert!(
            unread.contains(&format!(
                "every-machine-read {}: no gate machine's reading is pulled beside the watch's \
                 state, so whether it runs there, its place, is not known: {}",
                job.name,
                job.place.said()
            )),
            "{}: {unread:?}",
            job.name
        );
    }
    assert!(
        unread
            .iter()
            .any(|said| said.starts_with("every-machine-read jobs-read: ")),
        "{unread:?}"
    );
}

/// Verifies: REQ-CI-6242. Technique: boundary value analysis of twice the
/// period: a daily job good 48 hours ago is none, 48 hours and a second
/// ago an item; a continuous one by its day; a job of six hours by its
/// twelve; no good run, and no run at all; a good end said to lie ahead of
/// the watch's clock.
#[test]
fn a_job_whose_last_good_run_is_older_than_twice_its_period_is_an_item() {
    let with_good = |job: &'static str, good: Option<Timestamp>, ended: Option<End>| {
        judged_of(&machines(&move |at, seen| {
            if at == "router" && seen.job == job {
                seen.good = good;
                seen.ended.clone_from(&ended);
            }
        }))
    };
    let edge = ago(48);
    assert_eq!(
        with_good("sanitizers", Some(edge), Some(end(edge, "success"))),
        Vec::<String>::new()
    );
    let past = edge
        .checked_sub(SignedDuration::from_secs(1))
        .expect("a moment");
    assert_eq!(
        with_good("sanitizers", Some(past), Some(end(past, "success"))),
        [format!(
            "router sanitizers: its last good run ended {past}, 2\u{a0}d ago: more than twice \
             its period of 1\u{a0}d"
        )]
    );
    assert_eq!(
        with_good("fuzzing", Some(ago(25)), Some(end(ago(25), "success"))).len(),
        1,
        "a continuous job's day"
    );
    assert_eq!(
        with_good("fuzzing", Some(ago(23)), Some(end(ago(23), "success"))),
        Vec::<String>::new()
    );
    let snapshot = judged_of(&machines(&|at, seen| {
        if at == "atomos-build22" && seen.job == "toolchain-snapshot" {
            seen.good = Some(ago(13));
        }
    }));
    assert_eq!(snapshot.len(), 1);
    assert!(snapshot[0].contains("more than twice its period of 6\u{a0}h"));
    assert_eq!(
        with_good("sanitizers", None, None),
        ["router sanitizers: it has no run on record"]
    );
    assert_eq!(
        with_good("sanitizers", None, Some(end(ago(1), "exit-code"))),
        [
            "router sanitizers: its last run, recorded at 2026-12-31T05:00:00Z, ended with status \
          0 and said nothing; it has no good run on record"
        ]
    );
    let ahead = now()
        .checked_add(SignedDuration::from_hours(3))
        .expect("a moment");
    let skewed = with_good("sanitizers", Some(ahead), Some(end(ahead, "success")));
    assert_eq!(skewed.len(), 1);
    assert!(
        skewed[0].contains("3\u{a0}h ahead of the watch's clock"),
        "{skewed:?}"
    );
}

/// Verifies: REQ-CI-6242. Technique: decision table of a run's end against
/// its service (assurance-r5): a run ended by the shutdown's signal while
/// nothing runs the job is an item at once, whatever its age; the same
/// while the service runs again -- restarting -- none; a clean end none.
#[test]
fn a_run_ended_by_its_machine_s_shutdown_is_an_item_at_once() {
    let ended = |result: &'static str, active: &'static str| {
        judged_of(&machines(&move |at, seen| {
            if at == "atomos-build4" && seen.job == "budgets-judged" {
                seen.ended = Some(End {
                    said: Said::Nothing,
                    ..end(ago(2), result)
                });
                seen.service.active = active.to_owned();
            }
        }))
    };
    assert_eq!(
        ended("signal", "inactive"),
        [
            "atomos-build4 budgets-judged: its last run, recorded at 2026-12-31T04:00:00Z, was ended by \
          the signal TERM and said nothing"
        ]
    );
    assert_eq!(ended("signal", "activating"), Vec::<String>::new());
    assert_eq!(ended("success", "inactive"), Vec::<String>::new());
}

/// Verifies: REQ-CI-6242. Technique: breaker -- a failed run whose last
/// line holds what only its machine keeps (a crash's place, an address)
/// is an item that names where the line is kept and quotes none of it, so
/// that the watch's published items, anyone's to read, carry none; the
/// same run's own record quotes it.
#[test]
fn a_failed_run_s_last_line_stays_out_of_its_item() {
    let said = "error: AddressSanitizer: heap-buffer-overflow in crates/atomos-dns/src/read.rs:41 \
                fetching http://192.168.1.5:8471/corpus";
    let ended = End {
        said: Said::Line(said.to_owned()),
        ..end(ago(2), "exit-code")
    };
    assert!(ended.how().contains(said), "{}", ended.how());
    let items = judged_of(&machines(&|at, seen| {
        if at == "atomos-build4" && seen.job == "budgets-judged" {
            seen.ended = Some(ended.clone());
            seen.service.active = "inactive".to_owned();
        }
    }));
    assert_eq!(
        items,
        [
            "atomos-build4 budgets-judged: its last run, recorded at 2026-12-31T04:00:00Z, ended \
             with status 0, its last line kept in its record of runs"
        ]
    );
    for part in ["AddressSanitizer", "read.rs:41", "192.168.1.5"] {
        assert!(
            items.iter().all(|item| !item.contains(part)),
            "{part} in {items:?}"
        );
    }
}

/// Verifies: REQ-CI-6242. Technique: state-based -- restarts held to the
/// reading judged before, while systemd starts the service again after a
/// run that failed: rising, an item; the same, or fewer after a new start,
/// none; with no reading before, any restart rises from nought. A rise
/// after a good run is a service systemd restarts by its `Restart=`
/// (mutation's `Restart=always`), none.
#[test]
fn a_rising_restart_count_after_a_failed_run_is_an_item() {
    let restarted = |count: u32, result: &'static str| {
        machines(&move |at, seen| {
            if at == "atomos-build4" && seen.job == "mutation" {
                seen.service.restarts = count;
                seen.service.active = "activating".to_owned();
                seen.ended = Some(End {
                    said: Said::Nothing,
                    ..end(ago(1), result)
                });
            }
        })
    };
    let before: BTreeMap<String, Reading> = restarted(1269, "exit-code")
        .into_iter()
        .map(|taken| (taken.reading.machine.clone(), taken.reading))
        .collect();
    let judged_before = |count: u32, result: &'static str| {
        said(&judged(
            &restarted(count, result),
            &before,
            CODE,
            &line(),
            now(),
        ))
    };
    assert_eq!(
        judged_before(1270, "exit-code"),
        [
            "atomos-build4 mutation: systemd restarted it 1270 time(s) since its last start, 1269 \
          when the watch read it before, and its newest run did not end well"
        ]
    );
    assert_eq!(judged_before(1269, "exit-code"), Vec::<String>::new());
    assert_eq!(judged_before(2, "exit-code"), Vec::<String>::new());
    assert_eq!(judged_before(1270, "success"), Vec::<String>::new());
    assert_eq!(judged_of(&restarted(1, "exit-code")).len(), 1);
}

/// Verifies: REQ-CI-6242. Technique: equivalence partitioning of a machine's
/// own causes: a program of other schedule code; a reading older than
/// twice the reading job's period, whose jobs are kept unjudged -- the
/// watch's own machine's too.
#[test]
fn a_machine_s_program_and_its_reading_are_judged_too() {
    let mut taken = machines(&|_, _| {});
    taken[1].reading.code = "other".to_owned();
    let found = judged(&taken, &BTreeMap::new(), CODE, &line(), now());
    assert_eq!(
        said(&found),
        [format!(
            "atomos-build4 {PROGRAM}: its scheduled jobs run a program built from other \
             schedule code than the watch's checkout holds: cargo xtask schedule install, from \
             a checkout of develop"
        )]
    );
    let mut taken = machines(&|at, seen| {
        if at == "router" {
            *seen = absent(&seen.job.clone());
        }
    });
    taken[0].reading.read = ago(13);
    let found = judged(&taken, &BTreeMap::new(), CODE, &line(), now());
    assert_eq!(found.kept.iter().collect::<Vec<_>>(), ["router"]);
    assert_eq!(found.found.len(), 1, "{:?}", said(&found));
    assert!(said(&found)[0].starts_with(
        "router jobs-read: its reading of its jobs was taken 2026-12-30T17:00:00Z, 13\u{a0}h ago"
    ));
}

/// Verifies: REQ-CI-6119, REQ-CI-6242. Technique: decision table of a
/// job's systemd end and its own result: each run ended well while the
/// fuzzing loop fuzzes programs `develop` replaced -- the 12-23 to 12-28
/// failure --, a mutation part that tested no mutant, a sanitizers' run
/// not judged, a good result older than twice the period. Oracle:
/// decision 0059 ("a job that tests no mutant is no good run") -- good is
/// systemd's end and the job's result both; each an item of its machine,
/// the newest result said.
#[test]
fn a_run_that_ended_well_without_its_own_result_is_an_item() {
    let produced = |machine: &'static str, job: &'static str, produced: Produced| {
        judged_of(&machines(&move |at, seen| {
            if at == machine && seen.job == job {
                seen.produced = produced.clone();
            }
        }))
    };
    let stale = produced(
        "router",
        "fuzzing",
        Produced {
            newest: Some((
                ago(1),
                "read_tar: ran its campaign over 89abcdef".to_owned(),
            )),
            good: Some((ago(1), "89abcdef".to_owned())),
        },
    );
    assert_eq!(
        stale,
        [format!(
            "router fuzzing: its last good result, ended {}, is none: it fuzzed 89abcdef, which \
             is no commit of develop's line; its newest result, ended {}: read_tar: ran its \
             campaign over 89abcdef",
            ago(1),
            ago(1)
        )]
    );
    let untested = produced(
        "atomos-build4",
        "mutation",
        Produced {
            newest: Some((
                ago(1),
                "atomos-tar part 0/1 at 0123abcd: it tested no mutant".to_owned(),
            )),
            good: None,
        },
    );
    assert_eq!(
        untested,
        [format!(
            "atomos-build4 mutation: it has no good result; its newest result, ended {}: \
             atomos-tar part 0/1 at 0123abcd: it tested no mutant",
            ago(1)
        )]
    );
    let old = produced(
        "router",
        "sanitizers",
        Produced {
            newest: Some((ago(1), "address at 0123abcd: not judged".to_owned())),
            good: Some((ago(49), LANDED.to_owned())),
        },
    );
    assert_eq!(
        old,
        [format!(
            "router sanitizers: its last good result ended {}, 2\u{a0}d 1\u{a0}h ago: more than \
             twice its period of 1\u{a0}d; its newest result, ended {}: address at 0123abcd: not \
             judged",
            ago(49),
            ago(1)
        )]
    );
}

/// Verifies: REQ-CI-6242. Technique: scenario of the watch's gathering --
/// its own machine's reading where the job keeps it, a pulled one of
/// another machine, one pulled under another machine's name, one out of
/// form, a file of no machine's name; the readings judged before kept and
/// read back.
#[test]
fn the_watch_gathers_its_own_reading_and_every_pulled_one() {
    use super::{JUDGED, READINGS, WATCHING, before, gathered, reading};
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let state = directory.path().join("state");
    let unnamed = reading::Untaken::Unnamed("../elsewhere".to_owned());
    let none = gathered(&state, Err(unnamed), now());
    assert_eq!(none.taken, Vec::<super::Taken>::new());
    assert!(
        none.unread[WATCHING].contains("\"../elsewhere\" is none a reading carries"),
        "{:?}",
        none.unread
    );
    let taken = machines(&|_, _| {});
    std::fs::create_dir_all(state.join(READINGS)).expect("made");
    let pulled = |name: &str, text: &str| {
        std::fs::write(state.join(READINGS).join(name), text).expect("written");
    };
    pulled("atomos-build4.tsv", &reading::written(&taken[1].reading));
    pulled("atomos-build5.tsv", &reading::written(&taken[2].reading));
    pulled("atomos-build6.tsv", "x\n");
    pulled("notes.txt", "");
    // A machine's reading that is no file to read.
    std::fs::create_dir(state.join(READINGS).join("atomos-build7.tsv")).expect("made");
    let jobs = gathered(&state, Ok(taken[0].reading.clone()), now());
    let read: Vec<(&str, bool)> = jobs
        .taken
        .iter()
        .map(|one| (one.reading.machine.as_str(), one.watching))
        .collect();
    assert_eq!(read, [("router", true), ("atomos-build4", false)]);
    let unread: Vec<&String> = jobs.unread.keys().collect();
    assert_eq!(unread.len(), 4, "{:?}", jobs.unread);
    assert!(jobs.unread["atomos-build7"].contains("atomos-build7.tsv could not be read"));
    assert!(
        jobs.unread["atomos-build5"]
            .ends_with("is a reading of atomos-build22, not of atomos-build5")
    );
    assert!(jobs.unread["atomos-build6"].contains("is out of its form"));
    assert!(jobs.unread.keys().any(|key| key.ends_with("notes.txt")));
    std::fs::create_dir_all(state.join(JUDGED)).expect("made");
    std::fs::write(
        state.join(JUDGED).join("atomos-build4.tsv"),
        reading::written(&taken[1].reading),
    )
    .expect("written");
    std::fs::write(state.join(JUDGED).join("broken.tsv"), "x\n").expect("written");
    let judged_before = before(&state);
    assert_eq!(judged_before.keys().collect::<Vec<_>>(), ["atomos-build4"]);
    // Pulled readings that cannot be listed: said unread by their place.
    std::fs::remove_dir_all(state.join(READINGS)).expect("removed");
    std::fs::write(state.join(READINGS), "").expect("written");
    let unlisted = gathered(&state, Ok(taken[0].reading.clone()), now());
    assert!(
        unlisted.unread[&state.join(READINGS).display().to_string()]
            .starts_with("the pulled readings could not be listed: "),
        "{:?}",
        unlisted.unread
    );
}
