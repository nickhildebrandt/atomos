// SPDX-License-Identifier: Apache-2.0

//! The flakes stage (CONTRIBUTING §10, roadmap M0.100; the block
//! flakesbase), end to end through the driver's own program: a test
//! program started under a round's conditions (`cargo xtask __flakes
//! enter`), the rounds over fixtures that each fail under one condition
//! alone -- the stage's breakers, which the contract stage ran in every
//! gate while the stage was the shell's -- and the scope a checkout gives
//! it, one without `main` and `develop` among them, as the release VM's
//! is. Technique: scenario tests with fault injection, one cause a
//! fixture; the oracle is the specification -- which round each fixture
//! fails in, and how it is named.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_ci::base::Baseless;
use atomos_ci::flakes::bound::{Bound, Listed};
use atomos_ci::flakes::conditions::Place;
use atomos_ci::flakes::groups::Starving;
use atomos_ci::flakes::rounds::{Admission, Failure, Setting, Unit, rounds};
use atomos_ci::flakes::{Error, Scope, scope};
use atomos_conformance::obsolete::inventory::Edited;
use atomos_syscall_process::control_group::Hierarchy;
use atomos_task_grammar::model::Tier;
use atomos_testkit::processes::Followed;
use atomos_testkit::run::{Kept, Run};
use atomos_testkit::timeout::Timeout;

/// The driver's program, as cargo built it for these tests.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-xtask");

/// The scope of the stand-in hierarchy, below its mount.
const SCOPE: &str = "run-p41-i42.scope";

/// A fixture: a program that answers as a libtest program would, its runs
/// counted in a file beside it, failing where `failed` holds -- a test of
/// Bash over what it was given -- and doing `more` before it passes. A
/// second test, `aside`, passes in every run, so that a failing program's
/// log holds a passed test beside its failed one.
fn fixture(name: &str, failed: &str, more: &str) -> String {
    format!(
        "#!/bin/bash\n\
         if [ \"$1\" = --list ]; then\n\
             echo 'aside: test'; echo '{name}: test'; exit 0\n\
         fi\n\
         here=$(dirname \"$(readlink -f \"$0\")\")\n\
         printf . >> \"$here/{name}.ran\"\n\
         times=$(wc -c < \"$here/{name}.ran\")\n\
         one=0; for word in \"$@\"; do [ \"$word\" = --test-threads=1 ] && one=1; done\n\
         read -r low high < /proc/sys/net/ipv4/ip_local_port_range\n\
         mask=$(umask)\n\
         echo 'test aside ... ok'\n\
         if {failed}; then echo 'test {name} ... FAILED'; exit 101; fi\n\
         {more}\n\
         echo 'test {name} ... ok'\n"
    )
}

/// A breaker: its name, when it fails, what it does more, and what the
/// stage must name of it in which rounds.
type Fixture = (
    &'static str,
    &'static str,
    &'static str,
    &'static [(&'static str, &'static [u32])],
);

/// The breakers of the conditions: each fixture's name, when it fails,
/// what it does more, and what the stage must name of it -- the test, or
/// the program's why with its numbers as `N` -- in which rounds of twelve,
/// one a row. No bound of the clock is met here, however loaded the
/// machine is: each program's bound is an hour, and the bounds' own
/// breakers ([`BOUNDED`]) learn theirs from the load they run under.
const FIXTURES: &[Fixture] = &[
    ("one_thread", "[ $one = 1 ]", "", &[("one_thread", &[2, 5])]),
    (
        "zone",
        "[ \"$TZ\" != UTC ]",
        "",
        &[("zone", &[2, 3, 4, 5, 6])],
    ),
    (
        "umask",
        "[ \"$mask\" = 0002 ]",
        "",
        &[("umask", &[2, 4, 6])],
    ),
    (
        "ports",
        "[ $((high - low)) -lt 2000 ]",
        "",
        &[("ports", &[6])],
    ),
    // A test whose temporary directory lies deep: its program, which lies
    // in the test's own temporary directory, is not below it -- whatever
    // the temporary directory the test is run in.
    (
        "deep",
        "[ ${#TMPDIR} -ge 150 ] && [ \"${0#\"$TMPDIR\"/}\" = \"$0\" ]",
        "",
        &[("deep", &[12])],
    ),
    // A test that fails one run in five: caught, in the fifth.
    ("fifth", "[ \"$times\" = 5 ]", "", &[("fifth", &[5])]),
    // Ends itself with the status of a condition that could not be set,
    // naming no test, in the first round: a failure of its own, not one
    // of the conditions, which `enter` says in a line of its own.
    (
        "own_status",
        "false",
        "if [ \"$times\" = 1 ]; then exit 126; fi",
        &[("exited NNN and named no test", &[1])],
    ),
    // Killed by a signal in the third round, long before its bound.
    (
        "killed",
        "false",
        "if [ \"$times\" = 3 ]; then kill -9 $$; fi",
        &[("ended by signal N", &[3])],
    ),
    // Two failures of a program, each said apart.
    (
        "two_ways",
        "false",
        "if [ \"$times\" = 2 ]; then kill -9 $$; fi; if [ \"$times\" = 4 ]; then exit 3; fi",
        &[
            ("ended by signal N", &[2]),
            ("exited N and named no test", &[4]),
        ],
    ),
    // Bound to the machine, whole or by a test, as the list says: its
    // network's row runs on the machine's network, or without the test.
    ("bound_whole", "[ $((high - low)) -lt 2000 ]", "", &[]),
    (
        "bound_one",
        "[ $((high - low)) -lt 2000 ] && ! printf '%s\\n' \"$@\" | grep -qx -- --skip",
        "",
        &[],
    ),
    // A test runs with no capability, in a network of its own too.
    (
        "powerless",
        "! grep -q '^CapEff:[[:space:]]*0000000000000000$' /proc/self/status",
        "",
        &[],
    ),
    // The temporary directory on XFS in the eighth round and on ext4 in
    // the ninth, on tmpfs in every other: each a place of its own, the
    // run's directory on it (R93-3: two tests held only on tmpfs).
    ("xfs", "[ \"${TMPDIR##*/}\" = xfs ]", "", &[("xfs", &[8])]),
    (
        "ext4",
        "[ \"${TMPDIR##*/}\" = ext4 ]",
        "",
        &[("ext4", &[9])],
    ),
    // A test that holds 1,500 descriptors open at once: it passes under a
    // soft limit above them -- the gates' units' 524,288, and at least
    // 4,096 where these cases run ([`given_open_files`]) -- and
    // fails in the tenth round, under the 1,024 its row lowers the soft
    // limit to (R94-5: the bus's tests took their share from the soft
    // limit).
    (
        "descriptors",
        "! (for _ in $(seq 1 1500); do exec {held}</dev/null || exit 1; done) 2>/dev/null",
        "",
        &[("descriptors", &[10])],
    ),
    // Given the seed of its buses' delays in the eleventh round alone,
    // which it keeps beside it.
    (
        "bus_delays",
        "[ -n \"${ATOMOS_TESTKIT_BUS_DELAYS:-}\" ] && echo \"$ATOMOS_TESTKIT_BUS_DELAYS\" > \"$here/bus_delays.seed\"",
        "",
        &[("bus_delays", &[11])],
    ),
    // Starved in the seventh round, the seventh row's: what its group's
    // quota was, read while it runs, kept beside it, until it has seen the
    // quota put on and taken off -- the windows the seed "breakers" draws
    // do both within its bound, however loaded the machine is.
    (
        "starved",
        "false",
        "if [ \"$times\" = 7 ]; then\n\
           on=; off=\n\
           until [ -n \"$on\" ] && [ -n \"$off\" ]; do\n\
             for quota in \"$here\"/cgroup/*.scope/slot-*/cpu.max; do\n\
               read -r value < \"$quota\"\n\
               echo \"$value\" >> \"$here/starved.seen\"\n\
               case $value in '1000 100000') on=1;; 'max 100000') off=1;; esac\n\
             done\n\
             sleep 0.1\n\
           done\n\
         fi",
        &[],
    ),
];

/// The breakers of the bounds, in rounds of the first row, the second
/// and the first again: each hang forever where it hangs, so that any
/// bound ends it, and passes before under the load it then meets, so that
/// the bound it learns grows with that load.
const BOUNDED: &[Fixture] = &[
    // Slower on one thread than three times its first run: no failure,
    // as a bound learnt under one row holds no other.
    (
        "slower_alone",
        "false",
        "if [ $one = 1 ]; then sleep 3.5; else sleep 0.1; fi",
        &[],
    ),
    // Passes, then hangs in the third round, the first row's again: ended
    // by the bound its first pass under that row taught -- three times
    // what it took, never less than the floor -- not by the hour of the
    // never measured.
    (
        "hangs",
        "false",
        "echo 'test hangs ... '; if [ \"$times\" = 3 ]; then exec sleep infinity; fi",
        &[("ran past its bound of N s, still running hangs", &[3])],
    ),
    // The same, deaf to SIGTERM: ended past its bound and the grace.
    (
        "stubborn",
        "false",
        "trap '' TERM; echo 'test stubborn ... '; if [ \"$times\" = 3 ]; then sleep infinity; fi",
        &[("ran past its bound of N s, still running stubborn", &[3])],
    ),
];

/// The fixtures of `table` written in `directory`, a unit each.
fn laid_out(directory: &Path, table: &[Fixture]) -> Vec<Unit> {
    table
        .iter()
        .map(|(name, failed, more, _)| {
            let program = directory.join(name);
            atomos_testkit::executable::write(&program, fixture(name, failed, more), 0o755);
            Unit {
                program,
                directory: directory.to_path_buf(),
                krate: "fixtures".to_owned(),
                target: format!("test/{name}"),
                tests: None,
            }
        })
        .collect()
}

/// A stand-in of the hierarchy, under the fixtures' `directory`, which the
/// starved fixture reads its quota from; its processes under `root`, the
/// job process 41 in the scope.
fn stand_in(directory: &Path, root: &Path) -> Hierarchy {
    let hierarchy = Hierarchy {
        mount: directory.join("cgroup"),
        processes: root.join("proc"),
    };
    // Each group the rounds use laid as the kernel makes it, with the
    // files they write: the one module of control groups makes none.
    let scope = hierarchy.mount.join(SCOPE);
    let slots = (0..64).map(|slot| format!("slot-{slot}"));
    for group in std::iter::once(String::new())
        .chain(std::iter::once("runner".to_owned()))
        .chain(slots)
    {
        let group = scope.join(group);
        std::fs::create_dir_all(&group).expect("made");
        for file in [
            "cgroup.procs",
            "cgroup.subtree_control",
            "cgroup.kill",
            "cpu.max",
        ] {
            std::fs::write(group.join(file), "").expect("laid");
        }
    }
    std::fs::write(
        hierarchy.mount.join(SCOPE).join("cgroup.controllers"),
        "cpu memory pids\n",
    )
    .expect("written");
    std::fs::create_dir_all(hierarchy.processes.join("41")).expect("made");
    std::fs::write(
        hierarchy.processes.join("41/cgroup"),
        format!("0::/{SCOPE}\n"),
    )
    .expect("written");
    hierarchy
}

/// The rounds each of `failures` of `units` failed in, by its fixture and
/// what it was named by: its test, or its program's why with its numbers
/// as `N`; each with its log.
fn seen(units: &[Unit], failures: &[Failure]) -> BTreeMap<(String, String), Vec<u32>> {
    let mut seen: BTreeMap<(String, String), Vec<u32>> = BTreeMap::new();
    for failure in failures {
        let name = units[failure.unit]
            .target
            .trim_start_matches("test/")
            .to_owned();
        let what = failure.test.clone().unwrap_or_else(|| {
            failure
                .why
                .as_deref()
                .unwrap_or_default()
                .chars()
                .map(|character| {
                    if character.is_ascii_digit() {
                        'N'
                    } else {
                        character
                    }
                })
                .collect()
        });
        seen.entry((name, what)).or_default().push(failure.round);
        assert!(failure.log.is_file(), "{failure:?}");
    }
    seen
}

/// The table's wanted failures: each fixture's, by what it is named
/// with, in which rounds.
fn wanted(table: &[Fixture]) -> BTreeMap<(String, String), Vec<u32>> {
    table
        .iter()
        .flat_map(|(name, _, _, expected)| {
            expected
                .iter()
                .map(|(what, rounds)| (((*name).to_owned(), (*what).to_owned()), rounds.to_vec()))
        })
        .collect()
}

/// An hour: the bound of a program that never meets it, however loaded
/// the machine is.
const HOUR: Duration = Duration::from_hours(1);

/// Verifies: REQ-CI-658, REQ-CI-447, REQ-CI-448, REQ-CI-657, REQ-CI-660.
/// Technique: fault injection, a fixture a condition. Oracle: the
/// breakers' table -- each fixture named as it fails, in the rounds it
/// fails in, and nothing else; the starved row's quota put on in a window
/// and taken off.
#[test]
fn each_fixture_is_named_as_it_fails_and_nothing_else() {
    given_open_files(4_096);
    let root = tempfile::tempdir().expect("a directory of the test's own");
    let directory = root.path().join("fixtures");
    std::fs::create_dir(&directory).expect("made");
    let units = laid_out(&directory, FIXTURES);
    let hierarchy = stand_in(&directory, root.path());
    let starving = Starving::laid(&hierarchy, 41).expect("laid");
    let mut bound = Listed::new();
    bound.insert(
        ("fixtures".to_owned(), "test/bound_whole".to_owned()),
        Bound::Whole,
    );
    bound.insert(
        ("fixtures".to_owned(), "test/bound_one".to_owned()),
        Bound::Tests(vec!["bound_one".to_owned()]),
    );
    let setting = Setting {
        units: &units,
        rounds: 12,
        rows: (1..=12).collect(),
        jobs: units.len(),
        unmeasured: HOUR,
        floor: HOUR,
        budget: HOUR,
        seed: "breakers".to_owned(),
        out: root.path().join("out"),
        bound,
        enter: PathBuf::from(PROGRAM),
        starving: Some(&starving),
        processors: 4,
        kept: Vec::new(),
        left_out: Vec::new(),
        placed: Vec::new(),
        told: atomos_ci::admission::Told::new(),
        temporaries: places(root.path()),
    };
    let mut said = Vec::new();
    let ran = rounds(
        &setting,
        &mut |line| said.push(line.to_owned()),
        &mut Admission::default(),
    )
    .expect("ran");
    assert_eq!(ran.whole, 12, "{said:#?}");
    assert_eq!(ran.cut, None);
    assert_eq!(said.len(), 12);
    assert_eq!(seen(&units, &ran.failures), wanted(FIXTURES), "{said:#?}");
    // The starved fixture saw its quota put on in a window, and taken off.
    let quota = std::fs::read_to_string(directory.join("starved.seen")).expect("read");
    assert!(quota.lines().any(|line| line == "1000 100000"), "{quota}");
    assert!(quota.lines().any(|line| line == "max 100000"), "{quota}");
    let slot = hierarchy.mount.join(SCOPE).join("slot-0");
    assert_eq!(
        std::fs::read_to_string(slot.join("cgroup.procs")).expect("moved"),
        "0"
    );
    assert_eq!(
        std::fs::read_to_string(slot.join("cgroup.kill")).expect("emptied"),
        "1"
    );
    // What failed is said once a kind, with every round, its conditions
    // and its log.
    let lines = atomos_ci::flakes::said(&units, &ran.failures, ran.whole);
    let zone = lines
        .iter()
        .find(|line| line.starts_with("flakes: fixtures test/zone zone\t"))
        .expect("the zone's line");
    assert!(
        zone.contains("\tin 5 of 12 rounds: 2 (row 2: one thread, Pacific/Kiritimati"),
        "{zone}"
    );
    assert!(zone.contains("\tits log: "), "{zone}");
    let two = lines
        .iter()
        .filter(|line| line.starts_with("flakes: fixtures test/two_ways: "))
        .count();
    assert_eq!(two, 2, "{lines:#?}");
    // The buses' row's seed is said with its failure, and is what the
    // program was given.
    let delayed = lines
        .iter()
        .find(|line| line.starts_with("flakes: fixtures test/bus_delays bus_delays\t"))
        .expect("the buses' row's line");
    assert!(
        delayed.contains(
            "\tin 1 of 12 rounds: 11 (row 11: threads as processors, UTC, umask 022, the buses of its own"
        ) && delayed.contains("; its buses' delays drawn from \"breakers/11.1/fixtures test/bus_delays\")"),
        "{delayed}"
    );
    assert_eq!(
        std::fs::read_to_string(directory.join("bus_delays.seed")).expect("kept"),
        "breakers/11.1/fixtures test/bus_delays\n"
    );
}

/// This process's soft limit of open files raised to `at_least` where it
/// is lower -- a login's 1,024 -- by util-linux's `prlimit` (ci/tools.tsv),
/// the hard limit left as it is: every fixture is started with it but
/// under the row that lowers it, and the descriptors' breaker holds 1,500
/// open in every other round.
fn given_open_files(at_least: u64) {
    if soft_limit_of_open_files() < at_least {
        let raised = Run::new("prlimit")
            .args([
                format!("--pid={}", std::process::id()),
                format!("--nofile={at_least}:"),
            ])
            .stderr_to_stdout()
            .timeout(Timeout::Start)
            .output()
            .expect("ran");
        assert!(
            raised.status.success(),
            "{}",
            String::from_utf8_lossy(&raised.stdout)
        );
    }
    assert!(soft_limit_of_open_files() >= at_least);
}

/// This process's soft limit of open files, as `/proc/self/limits` says
/// it.
fn soft_limit_of_open_files() -> u64 {
    let limits = std::fs::read_to_string("/proc/self/limits").expect("read");
    limits
        .lines()
        .find_map(|line| line.strip_prefix("Max open files"))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|soft| soft.parse().ok())
        .expect("the soft limit of open files")
}

/// The run's temporary directories of the cases, below `root`: each
/// place's named by its file system, so that a fixture tells by its
/// `TMPDIR` which it was given -- the places' kinds are the stage's to
/// assert ([`atomos_ci::flakes::places::place_checked`]), not these cases'.
fn places(root: &Path) -> BTreeMap<Place, PathBuf> {
    Place::ALL
        .iter()
        .map(|place| {
            let directory = root.join("places").join(place.word());
            std::fs::create_dir_all(&directory).expect("made");
            (*place, directory)
        })
        .collect()
}

/// Verifies: REQ-CI-658, REQ-CI-447. Technique: fault injection, a
/// fixture that hangs forever where it hangs. Oracle: the bounds'
/// breakers' table -- a hang ended by the bound its first pass under the
/// row taught, at least the floor and below the never measured's hour,
/// the deaf one past the grace too, with the test it was still running;
/// a program slower on one thread than its first pass on many is not.
#[test]
fn a_program_is_ended_by_the_bound_its_row_taught() {
    let root = tempfile::tempdir().expect("a directory of the test's own");
    let directory = root.path().join("fixtures");
    std::fs::create_dir(&directory).expect("made");
    let units = laid_out(&directory, BOUNDED);
    let setting = Setting {
        units: &units,
        rounds: 3,
        rows: vec![1, 2],
        jobs: units.len(),
        unmeasured: HOUR,
        floor: Duration::from_secs(1),
        budget: HOUR,
        seed: "bounds".to_owned(),
        out: root.path().join("out"),
        bound: Listed::new(),
        enter: PathBuf::from(PROGRAM),
        starving: None,
        processors: 4,
        kept: Vec::new(),
        left_out: Vec::new(),
        placed: Vec::new(),
        told: atomos_ci::admission::Told::new(),
        temporaries: BTreeMap::new(),
    };
    let mut said = Vec::new();
    let ran = rounds(
        &setting,
        &mut |line| said.push(line.to_owned()),
        &mut Admission::default(),
    )
    .expect("ran");
    assert_eq!((ran.whole, ran.cut), (3, None), "{said:#?}");
    assert_eq!(seen(&units, &ran.failures), wanted(BOUNDED), "{said:#?}");
    for failure in &ran.failures {
        let taught = failure
            .why
            .as_deref()
            .and_then(|why| why.strip_prefix("ran past its bound of "))
            .and_then(|rest| rest.split_once(" s"))
            .and_then(|(seconds, _)| seconds.parse::<u64>().ok());
        assert!(
            taught.is_some_and(|seconds| seconds >= 3 && seconds < HOUR.as_secs()),
            "{failure:?}"
        );
    }
}

/// Verifies: REQ-CI-448, REQ-CI-447. Technique: fault injection -- a
/// program `enter` cannot become, and one that hangs before its bound of
/// the never measured. Oracle: specification -- the first is said as not
/// started under the round's conditions, with what `enter` said; the
/// second ended by that bound, named with its test where it began one.
#[test]
fn a_program_not_entered_or_never_measured_is_said_so() {
    let root = tempfile::tempdir().expect("a directory of the test's own");
    let directory = root.path().join("fixtures");
    std::fs::create_dir(&directory).expect("made");
    let missing = Unit {
        program: directory.join("missing"),
        directory: directory.clone(),
        krate: "fixtures".to_owned(),
        target: "test/missing".to_owned(),
        tests: None,
    };
    let hung = one(
        &directory,
        "hung",
        "echo 'running 1 test'; echo 'test hung ... '; exec sleep infinity",
        0,
    );
    let units = [missing, hung];
    let setting = Setting {
        units: &units,
        rounds: 1,
        rows: vec![1],
        jobs: units.len(),
        unmeasured: Duration::from_secs(2),
        floor: Duration::from_secs(1),
        budget: HOUR,
        seed: "unentered".to_owned(),
        out: root.path().join("out"),
        bound: Listed::new(),
        enter: PathBuf::from(PROGRAM),
        starving: None,
        processors: 1,
        kept: Vec::new(),
        left_out: Vec::new(),
        placed: Vec::new(),
        told: atomos_ci::admission::Told::new(),
        temporaries: BTreeMap::new(),
    };
    let ran = rounds(&setting, &mut |_| {}, &mut Admission::default()).expect("ran");
    let why = |unit: usize| {
        ran.failures
            .iter()
            .find(|failure| failure.unit == unit)
            .and_then(|failure| failure.why.clone())
            .unwrap_or_default()
    };
    let unentered = why(0);
    assert!(
        unentered.starts_with("could not be started under the round's conditions: ")
            && unentered.contains("missing"),
        "{unentered}"
    );
    assert!(
        [
            "ran past its bound of 2 s, still running hung",
            "ran past its bound of 2 s"
        ]
        .contains(&why(1).as_str()),
        "{}",
        why(1)
    );
    assert_eq!(ran.failures.len(), 2, "{:?}", ran.failures);
}

/// Verifies: REQ-CI-655, REQ-CI-677. Technique: boundary -- a budget
/// spent before the first round ends. Oracle: specification -- no program
/// starts past it, the round it ended is said with how many started, and
/// the one that started is the one the kept count holds least run over
/// every row, before one least run under the round's row alone.
#[test]
fn no_program_starts_once_the_budget_is_spent() {
    let root = tempfile::tempdir().expect("a directory of the test's own");
    let directory = root.path().join("fixtures");
    std::fs::create_dir(&directory).expect("made");
    let units: Vec<Unit> = (0..3)
        .map(|index| {
            let name = format!("slow_{index}");
            let program = directory.join(&name);
            atomos_testkit::executable::write(&program, fixture(&name, "false", "sleep 5"), 0o755);
            Unit {
                program,
                directory: directory.clone(),
                krate: "fixtures".to_owned(),
                target: format!("test/{name}"),
                tests: None,
            }
        })
        .collect();
    let setting = Setting {
        units: &units,
        rounds: 3,
        rows: vec![1],
        jobs: 1,
        unmeasured: HOUR,
        floor: Duration::from_secs(1),
        budget: Duration::from_secs(3),
        seed: "budget".to_owned(),
        out: root.path().join("out"),
        bound: Listed::new(),
        enter: PathBuf::from(PROGRAM),
        starving: None,
        processors: 1,
        // The second least run over every row, though run most under the
        // round's row; the first never under it, but most over all.
        kept: vec![
            vec![0, 9, 9, 9, 9, 9, 9],
            vec![3, 0, 0, 0, 0, 0, 0],
            vec![2, 2, 2, 2, 2, 2, 2],
        ],
        left_out: Vec::new(),
        placed: Vec::new(),
        told: atomos_ci::admission::Told::new(),
        temporaries: BTreeMap::new(),
    };
    let mut said = Vec::new();
    let ran = rounds(
        &setting,
        &mut |line| said.push(line.to_owned()),
        &mut Admission::default(),
    )
    .expect("ran");
    assert_eq!(ran.whole, 0);
    assert_eq!(ran.cut, Some((1, 1)), "{said:#?}");
    assert_eq!(ran.runs, [0, 1, 0], "{said:#?}");
    assert_eq!(ran.under[1], [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert!(
        said[0].ends_with(", the budget spent after 1 of its 3 programs"),
        "{said:#?}"
    );
    assert_eq!(
        ran.failures
            .iter()
            .map(|failure| failure.unit)
            .collect::<Vec<_>>(),
        Vec::<usize>::new()
    );
    // A budget spent before the first round starts none.
    let spent = Setting {
        budget: Duration::ZERO,
        ..setting
    };
    let mut said = Vec::new();
    let ran = rounds(
        &spent,
        &mut |line| said.push(line.to_owned()),
        &mut Admission::default(),
    )
    .expect("ran");
    assert_eq!((ran.whole, ran.cut), (0, Some((1, 0))));
    assert_eq!(said, ["round 1 of 3: not begun, the budget spent"]);
    assert_eq!(ran.runs, [0, 0, 0]);
}

/// Verifies: REQ-CI-6111. Technique: scenario -- two programs that each
/// keep two cores busy, measured, on a machine whose room holds both, the
/// run's jobserver holding one token beside the job's own. Oracle: the
/// rule of admission -- the first starts where none runs; the second,
/// whose cores the tokens do not cover beside the first's, waits for the
/// first to end rather than start beside it; every token taken goes back
/// as it came.
#[test]
fn a_program_the_tokens_do_not_cover_waits_for_the_one_running() {
    use atomos_ci::programs::pool::{self, Pool};
    use atomos_ci::programs::schedule::Pending;
    use atomos_syscall_process::jobserver::{Named, Server};

    let root = tempfile::tempdir().expect("a directory of the test's own");
    let directory = root.path().join("programs");
    std::fs::create_dir_all(&directory).expect("made");
    let marks = root.path().join("marks");
    let marked = format!(
        "echo start >>'{0}'; sleep 1; echo end >>'{0}'",
        marks.display()
    );
    let units = [
        one(&directory, "first", &marked, 0),
        one(&directory, "second", &marked, 0),
    ];
    let setting = Setting {
        units: &units,
        rounds: 1,
        rows: vec![1],
        jobs: units.len(),
        unmeasured: HOUR,
        floor: Duration::from_secs(1),
        budget: HOUR,
        seed: "admitted".to_owned(),
        out: root.path().join("out"),
        bound: Listed::new(),
        enter: PathBuf::from(PROGRAM),
        starving: None,
        processors: 64,
        kept: Vec::new(),
        left_out: Vec::new(),
        placed: Vec::new(),
        told: atomos_ci::admission::Told::new(),
        temporaries: BTreeMap::new(),
    };
    let server = Server::new_in(root.path(), 1).expect("the run's jobserver");
    let named = Named::Fifo(server.path().to_path_buf());
    let need = Pending {
        need: 2.0,
        measured: true,
    };
    let mut admission = Admission {
        drawing: Some(pool::Admission::looking(
            Some(Pool::opened(&named).expect("opened")),
            || 0,
        )),
        needs: vec![need, need],
    };
    let ran = rounds(&setting, &mut |_| {}, &mut admission).expect("ran");
    assert_eq!(ran.failures.len(), 0, "{:?}", ran.failures);
    assert_eq!(ran.runs, [1, 1]);
    assert_eq!(
        std::fs::read_to_string(&marks).expect("marked"),
        "start\nend\nstart\nend\n",
        "one after the other, never side by side"
    );
    assert_eq!(
        admission
            .drawing
            .as_ref()
            .and_then(pool::Admission::pool)
            .map(Pool::held),
        Some(0)
    );
    drop(admission);
    // Held until counted: a token dropped at once would be read again.
    let returned: Vec<_> = std::iter::from_fn(|| server.try_take().expect("read")).collect();
    assert_eq!(returned.len(), 1, "the token given back");
}

/// Verifies: REQ-CI-6111. Technique: scenario -- two programs the
/// machine's history never measured, on a machine whose room and tokens
/// hold both. Oracle: the rule of admission
/// (`atomos_ci::programs::schedule::settled`) -- the second never measured
/// starts only once the one never measured before it has run as long as
/// the machine's threads are looked at, so that its threads are among
/// them; both run.
#[test]
fn a_program_never_measured_waits_for_the_one_before_it_to_settle() {
    use atomos_ci::programs::pool;
    use atomos_ci::programs::schedule::{Pending, ROOM};

    let root = tempfile::tempdir().expect("a directory of the test's own");
    let directory = root.path().join("programs");
    std::fs::create_dir_all(&directory).expect("made");
    let marks = root.path().join("marks");
    let marked = format!("date +%s%N >>'{}'; sleep 1", marks.display());
    let units = [
        one(&directory, "first", &marked, 0),
        one(&directory, "second", &marked, 0),
    ];
    let setting = Setting {
        units: &units,
        rounds: 1,
        rows: vec![1],
        jobs: units.len(),
        unmeasured: HOUR,
        floor: Duration::from_secs(1),
        budget: HOUR,
        seed: "settled".to_owned(),
        out: root.path().join("out"),
        bound: Listed::new(),
        enter: PathBuf::from(PROGRAM),
        starving: None,
        processors: 64,
        kept: Vec::new(),
        left_out: Vec::new(),
        placed: Vec::new(),
        told: atomos_ci::admission::Told::new(),
        temporaries: BTreeMap::new(),
    };
    let never = Pending {
        need: 1.0,
        measured: false,
    };
    let mut admission = Admission {
        drawing: Some(pool::Admission::looking(None, || 0)),
        needs: vec![never, never],
    };
    let ran = rounds(&setting, &mut |_| {}, &mut admission).expect("ran");
    assert_eq!(ran.failures.len(), 0, "{:?}", ran.failures);
    assert_eq!(ran.runs, [1, 1]);
    let starts: Vec<u128> = std::fs::read_to_string(&marks)
        .expect("marked")
        .lines()
        .map(|line| line.parse().expect("nanoseconds"))
        .collect();
    assert_eq!(starts.len(), 2);
    // Half of it at the least, as each program says its start some
    // moments after it began; side by side they would start together.
    assert!(
        starts[1] - starts[0] >= ROOM.as_nanos() / 2,
        "the second started {} ns after the first",
        starts[1] - starts[0]
    );
}

/// A fixture `name` in `directory` that does `more` before it ends, with
/// `status`: its unit.
fn one(directory: &Path, name: &str, more: &str, status: u8) -> Unit {
    let program = directory.join(name);
    atomos_testkit::executable::write(
        &program,
        format!("#!/bin/bash\nif [ \"$1\" = --list ]; then exit 0; fi\n{more}\nexit {status}\n"),
        0o755,
    );
    Unit {
        program,
        directory: directory.to_path_buf(),
        krate: "fixtures".to_owned(),
        target: format!("test/{name}"),
        tests: None,
    }
}

/// Verifies: REQ-CI-566, REQ-CI-447. Technique: fault injection, a log
/// that cannot be made, written or read. Oracle: specification -- the
/// rounds end, naming the log, rather than passing what they could not
/// read.
#[test]
fn a_log_that_cannot_be_kept_ends_the_rounds_naming_it() {
    let root = tempfile::tempdir().expect("a directory of the test's own");
    let directory = root.path().join("fixtures");
    std::fs::create_dir(&directory).expect("made");
    let run = |unit: Unit, out: PathBuf| {
        let units = [unit];
        let setting = Setting {
            units: &units,
            rounds: 1,
            rows: vec![1],
            jobs: 1,
            unmeasured: HOUR,
            floor: Duration::from_secs(1),
            budget: HOUR,
            seed: "logs".to_owned(),
            out,
            bound: Listed::new(),
            enter: PathBuf::from(PROGRAM),
            starving: None,
            processors: 1,
            kept: Vec::new(),
            left_out: Vec::new(),
            placed: Vec::new(),
            told: atomos_ci::admission::Told::new(),
            temporaries: BTreeMap::new(),
        };
        match rounds(&setting, &mut |_| {}, &mut Admission::default()) {
            Err(atomos_ci::flakes::rounds::Error::Log { path, .. }) => path,
            other => panic!("{other:?}"),
        }
    };
    // The round's directory where a file is.
    let file = root.path().join("a-file");
    std::fs::write(&file, "").expect("written");
    let passes = one(&directory, "passes", "", 0);
    assert_eq!(run(passes.clone(), file.clone()), file.join("round-01"));
    // The program's log where a directory is.
    let out = root.path().join("taken");
    let log = out.join("round-01/fixtures__test_passes.log");
    std::fs::create_dir_all(&log).expect("made");
    assert_eq!(run(passes, out), log);
    // A log the program took away, after it passed and after it failed.
    let away = "rm -- \"$(readlink /proc/$$/fd/1)\"";
    let gone = root.path().join("gone");
    assert_eq!(
        run(one(&directory, "took_away", away, 0), gone.clone()),
        gone.join("round-01/fixtures__test_took_away.log")
    );
    assert_eq!(
        run(one(&directory, "took_away_failed", away, 1), gone.clone()),
        gone.join("round-01/fixtures__test_took_away_failed.log")
    );
}

/// A probe of the conditions a program starts with, said a line each.
const PROBE: &str = "#!/bin/bash\n\
    umask\n\
    echo \"$TZ\"\n\
    cat /proc/sys/net/ipv4/ip_local_port_range\n\
    grep '^CapEff:' /proc/self/status\n\
    echo \"$CARGO_MANIFEST_DIR $CARGO_PKG_NAME\"\n\
    echo \"${ATOMOS_SYSROOT-unset}\"\n\
    (exec 3<>/dev/tcp/127.0.0.1/9) 2>&1 | grep -o 'Connection refused\\|Network is unreachable'\n";

/// Verifies: REQ-CI-655, REQ-CI-660, REQ-CI-6121. Technique: scenario
/// through the driver's own program. Oracle: what the program reads of
/// itself -- the mask, the zone, the ports, no capability, cargo's
/// variables kept -- the sysroot of its configuration among them --, and
/// the loopback up, which refuses a connection rather than being
/// unreachable.
#[test]
fn a_program_starts_with_every_condition_of_its_round() {
    let root = tempfile::tempdir().expect("a directory of the test's own");
    let probe = root.path().join("probe");
    atomos_testkit::executable::write(&probe, PROBE, 0o755);
    let said = Run::new(PROGRAM)
        .args([
            "__flakes",
            "enter",
            "--umask",
            "002",
            "--network",
            "own",
            "--ports",
            "40000-40100",
        ])
        .args(["--zone", "Asia/Kathmandu", "--"])
        .args([&probe])
        .env("CARGO_MANIFEST_DIR", root.path())
        .env("CARGO_PKG_NAME", "atomos-probe")
        .env("ATOMOS_SYSROOT", root.path().join("target/sysroot"))
        .timeout(Timeout::Start)
        .output()
        .expect("ran");
    assert!(said.status.success(), "{said:?}");
    let text = String::from_utf8_lossy(&said.stdout);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines[0], "0002", "{text}");
    assert_eq!(lines[1], "Asia/Kathmandu", "{text}");
    assert_eq!(
        lines[2].split_whitespace().collect::<Vec<_>>(),
        ["40000", "40100"],
        "{text}"
    );
    assert_eq!(
        lines[3].split_whitespace().collect::<Vec<_>>(),
        ["CapEff:", "0000000000000000"],
        "{text}"
    );
    assert_eq!(
        lines[4],
        format!("{} atomos-probe", root.path().display()),
        "{text}"
    );
    assert_eq!(
        lines[5],
        root.path().join("target/sysroot").display().to_string(),
        "{text}"
    );
    assert_eq!(lines[6], "Connection refused", "{text}");
    // On the machine's network, the ports are the machine's.
    let machine = Run::new(PROGRAM)
        .args(["__flakes", "enter", "--umask", "022", "--"])
        .args([&probe])
        .timeout(Timeout::Start)
        .output()
        .expect("ran");
    let text = String::from_utf8_lossy(&machine.stdout);
    assert_eq!(text.lines().next(), Some("0022"), "{text}");
    assert_ne!(
        text.lines()
            .nth(2)
            .map(|line| line.split_whitespace().collect::<Vec<_>>()),
        Some(vec!["40000", "40100"]),
        "{text}"
    );
    // Named no condition and handed none of cargo's variables: the
    // driver's fixed environment, and nothing of cargo's.
    let bare = Run::new(PROGRAM)
        .args(["__flakes", "enter", "--"])
        .args([&probe])
        .env_remove("CARGO_MANIFEST_DIR")
        .env_remove("CARGO_PKG_NAME")
        .env_remove("ATOMOS_SYSROOT")
        .timeout(Timeout::Start)
        .output()
        .expect("ran");
    let text = String::from_utf8_lossy(&bare.stdout);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.get(1), Some(&"UTC"), "{text}");
    assert_eq!(lines.get(4), Some(&" "), "{text}");
    assert_eq!(lines.get(5), Some(&"unset"), "{text}");
}

/// Verifies: REQ-CI-6121. Technique: scenario through the rounds and the
/// driver's own program, in a workspace of the test's own with the
/// repository's configuration of cargo's, run where cargo gave this test
/// another sysroot and a loader's path of its own. Oracle: specification,
/// cargo's `[env]` and its dynamic library path -- the program reads the
/// sysroot beneath its workspace, and the loader's path of the directories
/// its build's scripts named, as cargo's own test run hands them, never the
/// caller's and never none.
#[test]
fn a_program_of_the_rounds_reads_the_sysroot_cargo_s_configuration_names() {
    let root = tempfile::tempdir().expect("a directory of the test's own");
    std::fs::create_dir(root.path().join(".cargo")).expect("made");
    std::fs::write(
        root.path().join(atomos_ci::admission::CONFIGURATION),
        include_str!("../../../.cargo/config.toml"),
    )
    .expect("written");
    let directory = root.path().join("fixtures");
    std::fs::create_dir(&directory).expect("made");
    let seen = directory.join("sysroot.seen");
    let units = [one(
        &directory,
        "sysroot",
        &format!(
            "printf '%s\\n%s' \"${{ATOMOS_SYSROOT-unset}}\" \"${{LD_LIBRARY_PATH-unset}}\" > '{}'",
            seen.display()
        ),
        0,
    )];
    // A directory a build script named to cargo, as the driver hands it
    // on: any path, the test's own.
    let linked = root.path().join("sysroot-libraries");
    let placed = atomos_ci::admission::placed(&directory, std::slice::from_ref(&linked), &|name| {
        std::env::var_os(name)
    })
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let setting = Setting {
        units: &units,
        rounds: 1,
        rows: vec![1],
        jobs: 1,
        unmeasured: HOUR,
        floor: Duration::from_secs(1),
        budget: HOUR,
        seed: "sysroot".to_owned(),
        out: root.path().join("out"),
        bound: Listed::new(),
        enter: PathBuf::from(PROGRAM),
        starving: None,
        processors: 1,
        kept: Vec::new(),
        left_out: Vec::new(),
        placed,
        told: atomos_ci::admission::Told::new(),
        temporaries: BTreeMap::new(),
    };
    let mut said = Vec::new();
    let ran = rounds(
        &setting,
        &mut |line| said.push(line.to_owned()),
        &mut Admission::default(),
    )
    .expect("ran");
    assert_eq!((ran.whole, ran.failures.len()), (1, 0), "{said:#?}");
    assert_eq!(
        std::fs::read_to_string(&seen).expect("the program wrote what it read"),
        format!(
            "{}\n{}",
            root.path().join("target/sysroot").display(),
            linked.display()
        )
    );
}

/// A probe of what a program inherits, said a line each: its descriptors,
/// as `ls` lists them -- its own directory's among them, 3 -- and the
/// jobserver's variables and the driver's word that a job draws on it,
/// `-` where one is not set.
const INHERITED: &str = "#!/bin/bash\n\
    echo $(ls /proc/self/fd)\n\
    echo \"${CARGO_MAKEFLAGS--} ${MAKEFLAGS--} ${MFLAGS--} ${ATOMOS_CI_JOBSERVER--}\"\n";

/// Verifies: REQ-CI-6083. Technique: scenario through the driver's own
/// program, started holding a descriptor open on exec and told the run's
/// jobserver by its name, with its variables and the driver's word that the job draws on it, as it
/// inherits them from the job that starts the rounds. Oracle:
/// specification -- the program starts with the standard streams alone
/// and no jobserver, nothing of the driver's beside its conditions.
#[test]
fn a_program_starts_with_the_standard_streams_alone_and_no_jobserver() {
    let root = tempfile::tempdir().expect("a directory of the test's own");
    let probe = root.path().join("probe");
    atomos_testkit::executable::write(&probe, INHERITED, 0o755);
    let path = root.path().join("log");
    let log = std::fs::File::create(&path).expect("made");
    let jobserver =
        atomos_syscall_process::jobserver::Server::new_in(root.path(), 2).expect("a jobserver");
    // Started holding a descriptor open on exec, as a job that starts the
    // rounds may hold one: the program it becomes holds none of it.
    let mut started = atomos_ci::process::Program::new("/bin/sh")
        .args(["-c", "exec 7</dev/null; exec \"$0\" \"$@\"", PROGRAM])
        .args(["__flakes", "enter", "--umask", "022", "--"])
        .arg(&probe)
        .env("ATOMOS_CI_JOBSERVER", "environment")
        .start(&log, Some(&jobserver))
        .expect("started");
    assert_eq!(
        started
            .wait(
                &mut atomos_syscall_process::supervision::Deadline::within(
                    Timeout::Start.duration()
                ),
                None
            )
            .expect("waited"),
        atomos_syscall_process::supervision::Waited::Exited(
            atomos_syscall_process::supervision::Exit::Code(0)
        )
    );
    let said = std::fs::read_to_string(&path).expect("read");
    assert_eq!(said, "0 1 2 3\n- - - -\n");
}

/// Verifies: REQ-CI-448. Technique: fault injection -- a condition that
/// cannot be set, and words out of their form. Oracle: specification --
/// the program never started, the status the stage reads as such, and
/// why said; words out of their form refused by the tree.
#[test]
fn a_condition_that_cannot_be_set_starts_nothing_and_says_why() {
    let root = tempfile::tempdir().expect("a directory of the test's own");
    let started = root.path().join("started");
    let said = Run::new(PROGRAM)
        .args(["__flakes", "enter", "--group"])
        .args([root.path().join("no-group")])
        .args(["--", "/usr/bin/touch"])
        .args([&started])
        .stderr_to_stdout()
        .timeout(Timeout::Start)
        .output()
        .expect("ran");
    assert_eq!(said.status.code(), Some(126), "{said:?}");
    let text = String::from_utf8_lossy(&said.stdout);
    assert!(text.contains("could not be moved into its group"), "{text}");
    assert!(!started.exists());
    let usage = Run::new(PROGRAM)
        .args(["__flakes", "rounds"])
        .stderr_to_stdout()
        .timeout(Timeout::Start)
        .output()
        .expect("ran");
    assert_eq!(usage.status.code(), Some(3), "{usage:?}");
    let refused = Run::new(PROGRAM)
        .args(["__flakes", "enter", "--umask", "9", "--", "/bin/true"])
        .stderr_to_stdout()
        .timeout(Timeout::Start)
        .output()
        .expect("ran");
    // Words out of their form are the tree's to refuse, at the usage
    // status, before any condition is set.
    assert_eq!(refused.status.code(), Some(3), "{refused:?}");
    assert!(String::from_utf8_lossy(&refused.stdout).contains("--umask"));
    // Ports for the machine's network, whose ports are the machine's: a
    // usage error too, nothing started.
    let unpaired = Run::new(PROGRAM)
        .args([
            "__flakes",
            "enter",
            "--network",
            "machine",
            "--ports",
            "40000-41023",
        ])
        .args(["--", "/usr/bin/touch"])
        .args([&started])
        .stderr_to_stdout()
        .timeout(Timeout::Start)
        .output()
        .expect("ran");
    assert_eq!(unpaired.status.code(), Some(3), "{unpaired:?}");
    assert!(String::from_utf8_lossy(&unpaired.stdout).contains("--network machine"));
    assert!(!started.exists());
}

/// Git asked in `root`, which must agree.
fn ran_git(root: &Path, arguments: &[&str]) {
    let said = Run::new("git")
        .args(arguments)
        .current_dir(root)
        .timeout(Timeout::Start)
        .output()
        .expect("git ran");
    assert!(said.status.success(), "git {arguments:?}: {said:?}");
}

/// A checkout as the release VM's is: three commits on a branch that is
/// neither `main` nor `develop`, detached at its last -- the workspace's
/// and the crates' manifests, then a test added to `crates/atomos-alpha`,
/// then one to `crates/atomos-beta` and a change of `ci/`.
fn detached_checkout() -> tempfile::TempDir {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path();
    std::fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/atomos-alpha\", \"crates/atomos-beta\"]\n",
    )
    .expect("written");
    for krate in ["atomos-alpha", "atomos-beta"] {
        std::fs::create_dir_all(root.join("crates").join(krate).join("src")).expect("made");
        std::fs::write(
            root.join("crates").join(krate).join("Cargo.toml"),
            format!("[package]\nname = \"{krate}\"\n"),
        )
        .expect("written");
    }
    std::fs::create_dir_all(root.join("ci")).expect("made");
    atomos_testkit::repository::made(root, &["-b", "bundle"]);
    ran_git(root, &["config", "user.email", "tests@atomos.invalid"]);
    ran_git(root, &["config", "user.name", "tests"]);
    ran_git(root, &["add", "-A"]);
    ran_git(root, &["commit", "-q", "-m", "the crates' manifests"]);
    std::fs::write(
        root.join("crates/atomos-alpha/src/lib.rs"),
        "#[test]\nfn alpha() {}\n",
    )
    .expect("written");
    ran_git(root, &["add", "-A"]);
    ran_git(root, &["commit", "-q", "-m", "one"]);
    std::fs::write(
        root.join("crates/atomos-beta/src/lib.rs"),
        "#[test]\nfn beta() {}\n",
    )
    .expect("written");
    std::fs::write(root.join("ci/list.tsv"), "").expect("written");
    ran_git(root, &["add", "-A"]);
    ran_git(root, &["commit", "-q", "-m", "two"]);
    ran_git(root, &["checkout", "-q", "--detach"]);
    directory
}

/// Verifies: REQ-CI-655, REQ-CI-656, REQ-CI-654, REQ-CI-6110
/// (archreview-r41 R41-4, archreview-r93 R93-8). Technique: scenario over
/// a checkout without `main` or `develop`. Oracle: specification -- the
/// release tier's scope is every crate, asked of no branch; another tier's
/// is the tests the change since the driver's base adds or edits, said
/// with the base; a change no crate holds, and one of no test, repeat
/// nothing; a base named that is no commit, and none named where no
/// `develop` is there to part from, are refused, saying why.
#[test]
fn a_checkout_without_main_has_its_scope_and_a_missing_base_is_named() {
    let directory = detached_checkout();
    let root = directory.path();
    assert_eq!(
        scope(root, Tier::Release, None)
            .ok()
            .map(|(scope, _)| scope),
        Some(Scope::Every)
    );
    let undeveloped = scope(root, Tier::Feature, None).expect_err("no develop");
    assert!(matches!(
        undeveloped,
        Error::Baseless(Baseless::Undeveloped)
    ));
    let test = |krate: &str, name: &str| {
        (
            (krate.to_owned(), format!("lib/{}", krate.replace('-', "_"))),
            Edited::Tests(BTreeSet::from([name.to_owned()])),
        )
    };
    let (changed, why) = scope(root, Tier::Feature, Some("HEAD~1")).expect("a scope");
    assert_eq!(
        changed,
        Scope::Tests(BTreeMap::from([test("atomos-beta", "beta")]))
    );
    let parent = common::commit_of(root, "HEAD~1");
    assert_eq!(
        why,
        format!(
            "the tests added or edited since the base ({parent}, HEAD~1 as ATOMOS_AFFECTED_BASE \
             names it): 1 test(s) of 1 program(s)"
        )
    );
    let (every, _) = scope(root, Tier::Feature, Some("HEAD~1~1")).expect("a scope");
    assert_eq!(
        every,
        Scope::Tests(BTreeMap::from([
            test("atomos-alpha", "alpha"),
            test("atomos-beta", "beta")
        ]))
    );
    let missing = scope(root, Tier::Feature, Some("main")).expect_err("no main");
    assert_eq!(
        atomos_error::said(&missing),
        "the change has no base to compare with: ATOMOS_AFFECTED_BASE names main, which is no \
         commit of the repository"
    );
    std::fs::write(root.join("ci/list.tsv"), "a row\n").expect("written");
    let (nothing, why) = scope(root, Tier::Commit, Some("HEAD")).expect("a scope");
    assert_eq!(nothing, Scope::Nothing);
    let head = common::commit_of(root, "HEAD");
    assert_eq!(
        why,
        format!(
            "nothing changed since the base ({head}, HEAD as ATOMOS_AFFECTED_BASE names it) is a \
             crate's own: stage 3 repeats every test"
        )
    );
    // A file of a crate that holds no test is no test's change.
    std::fs::write(root.join("crates/atomos-alpha/src/new.rs"), "").expect("written");
    assert_eq!(
        scope(root, Tier::Commit, Some("HEAD")).ok(),
        Some((
            Scope::Nothing,
            format!(
                "no test is added or edited since the base ({head}, HEAD as ATOMOS_AFFECTED_BASE \
                 names it): stage 3 repeats every test"
            )
        ))
    );
    // A test in an untracked file of a crate is the change's.
    std::fs::write(
        root.join("crates/atomos-alpha/src/lib.rs"),
        "mod new;\n#[test]\nfn alpha() {}\n",
    )
    .expect("written");
    std::fs::write(
        root.join("crates/atomos-alpha/src/new.rs"),
        "#[test]\nfn fresh() {}\n",
    )
    .expect("written");
    assert_eq!(
        scope(root, Tier::Commit, Some("HEAD"))
            .ok()
            .map(|(scope, _)| scope),
        Some(Scope::Tests(BTreeMap::from([test(
            "atomos-alpha",
            "new::fresh"
        )])))
    );
}

/// Verifies: REQ-CI-605, REQ-CI-655. Technique: scenario through the
/// driver's program, a test that fails under one row alone, of a run of
/// the flakes stage alone -- its record as the stage keeps it for a rerun
/// (`flakes-rerun/failed.log`, `flakes-rerun/programs/flakes.recorded`). Oracle:
/// specification -- `cargo xtask test --record RUN --only TEST --condition ROW`
/// runs it under that row's conditions, as the stage's round did: it fails
/// under the row it failed in and passes under another; the starved row
/// is refused, naming the stage's own way.
#[test]
fn a_rerun_under_a_row_meets_the_test_where_its_round_failed() {
    let run = tempfile::tempdir().expect("a directory of the test's own");
    let program = run.path().join("zone-01");
    atomos_testkit::executable::write(
        &program,
        "#!/bin/bash\n\
         echo 'test aside ... ok'\n\
         if [ \"$TZ\" = Pacific/Kiritimati ]; then echo 'test zone ... FAILED'; exit 101; fi\n\
         echo 'test zone ... ok'\n",
        0o755,
    );
    let kept = run.path().join("flakes-rerun");
    std::fs::create_dir_all(kept.join("programs")).expect("made");
    std::fs::write(
        kept.join("failed.log"),
        format!("     Running {}\ntest zone ... FAILED\n", program.display()),
    )
    .expect("written");
    std::fs::write(
        kept.join("programs/flakes.recorded"),
        format!(
            "{{\"program\":\"{}\",\"arguments\":[],\"directory\":\"/\",\"environment\":{{\"CARGO_PKG_NAME\":\"atomos-zone\"}},\"target\":\"test/zone\"}}\n",
            program.display()
        ),
    )
    .expect("written");
    let places = tmpfs_place();
    let rerun = |row: &str| {
        Run::new(PROGRAM)
            .env("ATOMOS_FLAKES_PLACES", places.path())
            .args(["test", "--record"])
            .args([run.path()])
            .args(["--only", "zone", "--times", "2", "--condition", row])
            .stderr_to_stdout()
            .timeout(Timeout::Start)
            .output()
            .expect("ran")
    };
    let failed = rerun("2");
    let said = String::from_utf8_lossy(&failed.stdout);
    assert_eq!(failed.status.code(), Some(1), "{said}");
    // Twice, in the row's one temporary directory.
    assert!(said.contains("zone failed 2 of 2 runs"), "{said}");
    let passed = rerun("1");
    assert_eq!(
        passed.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&passed.stdout)
    );
    let starved = rerun("7");
    let said = String::from_utf8_lossy(&starved.stdout);
    assert_eq!(starved.status.code(), Some(1), "{said}");
    assert!(said.contains("ATOMOS_FLAKES_ROWS=7"), "{said}");
    // A row's place not there, and no machine-bound list to read, are
    // said, and nothing is run.
    let nowhere = tempfile::tempdir().expect("a directory of the test's own");
    let unplaced = Run::new(PROGRAM)
        .env("ATOMOS_FLAKES_PLACES", nowhere.path())
        .args(["test", "--record"])
        .args([run.path()])
        .args(["--only", "zone", "--condition", "1"])
        .stderr_to_stdout()
        .timeout(Timeout::Start)
        .output()
        .expect("ran");
    let said = String::from_utf8_lossy(&unplaced.stdout);
    assert_eq!(unplaced.status.code(), Some(1), "{said}");
    assert!(
        said.contains("the row's temporary directory could not be had"),
        "{said}"
    );
    let unlisted = Run::new(PROGRAM)
        .current_dir(nowhere.path())
        .env("ATOMOS_FLAKES_PLACES", places.path())
        .args(["test", "--record"])
        .args([run.path()])
        .args(["--only", "zone", "--condition", "1"])
        .stderr_to_stdout()
        .timeout(Timeout::Start)
        .output()
        .expect("ran");
    let said = String::from_utf8_lossy(&unlisted.stdout);
    assert_eq!(unlisted.status.code(), Some(1), "{said}");
    assert!(said.contains("the machine-bound list"), "{said}");
}

/// The cargo that built the tests, which builds the planted workspace's.
const CARGO: &str = env!("CARGO");

/// A workspace planted for the job: `atomos-alpha`, a library whose one
/// test fails wherever it runs, and `atomos-beta`, untouched; the
/// machine-bound list, empty; its lock written by the real cargo, every
/// file committed, then a test of `atomos-alpha` added in the tree that
/// holds that the zone is UTC ([`ZONE`]).
fn planted_workspace() -> tempfile::TempDir {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path();
    let manifest = |name: &str| {
        format!(
            "[package]\nname = \"{name}\"\nedition = \"2024\"\nlicense = \"Apache-2.0\"\npublish = false\nversion = \"0.1.0\"\n"
        )
    };
    for (path, text) in [
        (
            "Cargo.toml",
            "[workspace]\nresolver = \"3\"\nmembers = [\"crates/atomos-alpha\", \"crates/atomos-beta\"]\n".to_owned(),
        ),
        ("crates/atomos-alpha/Cargo.toml", manifest("atomos-alpha")),
        ("crates/atomos-alpha/src/lib.rs", UNTOUCHED.to_owned()),
        ("crates/atomos-beta/Cargo.toml", manifest("atomos-beta")),
        ("crates/atomos-beta/src/lib.rs", "//! B.\n".to_owned()),
        ("ci/machine-bound.tsv", "# columns:\tcrate\ttarget\ttest\twhy\n".to_owned()),
    ] {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
        std::fs::write(path, text).expect("written");
    }
    let locked = Run::new(CARGO)
        .args(["generate-lockfile", "--offline"])
        .current_dir(root)
        .timeout(Timeout::Start)
        .output()
        .expect("cargo ran");
    assert!(locked.status.success(), "{locked:?}");
    atomos_testkit::repository::made(root, &["-b", "bundle"]);
    ran_git(root, &["config", "user.email", "tests@atomos.invalid"]);
    ran_git(root, &["config", "user.name", "tests"]);
    ran_git(root, &["add", "-A"]);
    ran_git(root, &["commit", "-q", "-m", "one"]);
    std::fs::write(root.join("crates/atomos-alpha/src/lib.rs"), ZONE).expect("written");
    directory
}

/// The library of `atomos-alpha` the planted workspace commits: its one
/// test fails wherever it runs, so that a run that repeats it fails.
const UNTOUCHED: &str = "//! A.\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn untouched() {\n        panic!(\"repeated though the change did not edit it\");\n    }\n}\n";

/// The library of `atomos-alpha` the planted change writes: [`UNTOUCHED`]
/// with a test added that holds that the zone is UTC.
const ZONE: &str = "//! A.\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn untouched() {\n        panic!(\"repeated though the change did not edit it\");\n    }\n\n    #[test]\n    fn zone() {\n        assert_eq!(std::env::var(\"TZ\").as_deref(), Ok(\"UTC\"));\n    }\n}\n";

/// The job run in `root` as a run of the feature tier starts it, with
/// `rows` and `rounds`: its status and its log.
fn job(root: &Path, rows: &str, rounds: &str) -> (Option<i32>, String) {
    job_in(root, (rows, rounds), &root.join("target"), &[])
}

/// A directory of the places of the test's own, its tmpfs place on
/// `/dev/shm` -- a tmpfs on every Linux system -- for the rows on tmpfs,
/// which the cases take: the machine's places are its own to lay
/// (`ci/host-setup.sh`), and the stage holds a place to its kind wherever
/// it is.
fn tmpfs_place() -> tempfile::TempDir {
    let places = tempfile::tempdir_in("/dev/shm").expect("a directory of the test's own");
    std::fs::create_dir(places.path().join("tmpfs")).expect("made");
    places
}

/// [`job`] with the target directory `target` and the variables `more`.
fn job_in(
    root: &Path,
    (rows, rounds): (&str, &str),
    target: &Path,
    more: &[(&str, &str)],
) -> (Option<i32>, String) {
    let run = root.join("run");
    std::fs::create_dir_all(&run).expect("made");
    let places = tmpfs_place();
    let said = Run::new(PROGRAM)
        .args(["__job", "flakes/rounds"])
        .current_dir(root)
        .env("ATOMOS_FLAKES_PLACES", places.path())
        .env("CARGO", CARGO)
        .env("CARGO_TARGET_DIR", target)
        .env("ATOMOS_CI_TIER", "feature")
        .env("ATOMOS_CI_STRICT", "0")
        .env("ATOMOS_CI_RUN", &run)
        // The run's history and driver, as the driver hands every job:
        // the test's own, never the caller's, which a run that starts this
        // test may not set.
        .env("ATOMOS_CI_HISTORY", root.join("history"))
        .env("ATOMOS_CI_DRIVER", PROGRAM)
        .env("ATOMOS_AFFECTED_BASE", "HEAD")
        .env("ATOMOS_FLAKES_ROWS", rows)
        .env("ATOMOS_FLAKES_ROUNDS", rounds)
        // None of a run's own: the stage that runs this test may be
        // asked for a seed or programs, and is drawn on the run's
        // jobserver.
        .env_remove("ATOMOS_FLAKES_SEED")
        .env_remove("ATOMOS_FLAKES_PROGRAMS")
        .env_remove("ATOMOS_CI_JOBSERVER");
    let said = more
        .iter()
        .fold(said, |run, (name, value)| run.env(name, value))
        .stderr_to_stdout()
        .timeout(Timeout::Build)
        .output()
        .expect("ran");
    (
        said.status.code(),
        String::from_utf8_lossy(&said.stdout).into_owned(),
    )
}

/// Verifies: REQ-CI-655, REQ-CI-447, REQ-CI-677, REQ-CI-6110. Technique:
/// scenario through the job on a workspace of the test's own. Oracle:
/// specification -- the test the change adds is built and repeated, by
/// its name, and no other test, of its program or of the crate untouched;
/// the run says how often the test ran, which rules out no failure rate
/// for its program, and adds no run of the program to the kept count --
/// only whole runs count --, and a run that names no rows starts with the
/// row the kept count holds least run; a
/// test that holds under one row and fails under another fails the job,
/// named with its round and its conditions; rows outside the table, and no
/// count of rounds, are refused.
#[test]
fn the_job_repeats_the_tests_a_change_adds_or_edits() {
    let directory = planted_workspace();
    let root = directory.path();
    let (status, log) = job(root, "1", "2");
    assert_eq!(status, Some(0), "{log}");
    for line in [
        "flakes: the tests added or edited since the base (",
        ", HEAD as ATOMOS_AFFECTED_BASE names it): 1 test(s) of 1 program(s)\n",
        "flakes: atomos-alpha lib/atomos_alpha: 1 of its tests repeated: tests::zone\n",
        "flakes: 1 programs, ",
    ] {
        assert!(log.contains(line), "{line}: {log}");
    }
    assert!(
        log.contains("round 2 of 2 (row 1: threads as processors, UTC, umask 022): 0 failure(s)"),
        "{log}"
    );
    assert!(
        log.contains("flakes: 2 of 2 round(s) of 1 programs within 20 min: the 1 test(s) the change adds or edits, of 1 program(s), each ran 2 to 2 times, alone: no run of their programs, which rules out no failure rate for one"),
        "{log}"
    );
    let at = root.join("target/flakes/runs.tsv");
    let kept = std::fs::read_to_string(&at).expect("kept");
    assert!(
        !kept.contains("\tlib/atomos_alpha\t"),
        "a named test's runs are no run of its program: {kept}"
    );
    // Rows named by none: the least run first, row 1, which the kept count
    // holds run twice by a whole run of the program, last.
    let since = kept
        .lines()
        .next()
        .and_then(|line| line.strip_prefix("# since: "))
        .expect("the count's first day");
    std::fs::write(
        &at,
        format!("{kept}{since}\tatomos-alpha\tlib/atomos_alpha\t1\t2\n"),
    )
    .expect("written");
    let (_, log) = job(root, "", "1");
    assert!(
        log.contains(" under rows 2 3 4 5 6 7 8 9 10 11 12 1 in turn, ")
            && log.contains("round 1 of 1 (row 2: one thread"),
        "{log}"
    );
    let (status, log) = job(root, "1,2", "2");
    assert_eq!(status, Some(1), "{log}");
    assert!(
        log.contains("  FAIL  flakes: atomos-alpha lib/atomos_alpha tests::zone\tin 1 of 2 rounds: 2 (row 2: one thread, Pacific/Kiritimati"),
        "{log}"
    );
    let (status, log) = job(root, "13", "2");
    assert_eq!(status, Some(1), "{log}");
    assert!(
        log.contains("ATOMOS_FLAKES_ROWS names \"13\", no row: the rows are 1 to 12"),
        "{log}"
    );
    let (status, log) = job(root, "1", "none");
    assert_eq!(status, Some(1), "{log}");
    assert!(
        log.contains("ATOMOS_FLAKES_ROUNDS is \"none\", no count of rounds"),
        "{log}"
    );
}

/// Verifies: REQ-CI-655, REQ-CI-659. Technique: scenario through the job
/// on a workspace of the test's own, a second program in the changed
/// crate. Oracle: specification -- a run given a seed draws from it, and
/// one given a program runs it alone, the machine-bound list held to every
/// program of the scope all the same; a program the scope does not build
/// is refused.
#[test]
fn a_run_given_its_seed_and_a_program_runs_that_program_alone() {
    let directory = planted_workspace();
    let root = directory.path();
    let tests = root.join("crates/atomos-alpha/tests");
    std::fs::create_dir_all(&tests).expect("made");
    std::fs::write(tests.join("other.rs"), "//! O.\n#[test]\nfn other() {}\n").expect("written");
    std::fs::write(
        root.join("ci/machine-bound.tsv"),
        "# columns:\tcrate\ttarget\ttest\twhy\n\
         atomos-alpha\ttest/other\t*\tits why\n",
    )
    .expect("written");
    let given = [
        ("ATOMOS_FLAKES_SEED", "a-seed/of-a-run"),
        ("ATOMOS_FLAKES_PROGRAMS", "atomos-alpha lib/atomos_alpha"),
    ];
    let (status, log) = job_in(root, ("1", "2"), &root.join("target"), &given);
    assert_eq!(status, Some(0), "{log}");
    assert!(log.contains("flakes: 1 programs, "), "{log}");
    assert!(
        log.contains(
            " at a time, 2 rounds within 20 min under rows 1 in turn, their orders drawn from \"a-seed/of-a-run\";"
        ),
        "{log}"
    );
    let elsewhere = [("ATOMOS_FLAKES_PROGRAMS", "atomos-beta lib/atomos_beta")];
    let (status, log) = job_in(root, ("1", "1"), &root.join("target"), &elsewhere);
    assert_eq!(status, Some(1), "{log}");
    assert!(
        log.contains("ATOMOS_FLAKES_PROGRAMS names atomos-beta lib/atomos_beta, which the scope does not build"),
        "{log}"
    );
}

/// Verifies: REQ-CI-655, REQ-CI-656, REQ-CI-659, REQ-CI-566. Technique:
/// fault injection through the job on a workspace of the test's own.
/// Oracle: specification -- a target directory with no room for the
/// logs, a row of the machine-bound list its program does not bear out
/// and tests that do not build each fail the job, named; a change of no
/// test, and one of no crate's own, repeat nothing and pass.
#[test]
fn the_job_names_what_kept_it_from_its_rounds() {
    let directory = planted_workspace();
    let root = directory.path();
    let file = root.join("a-file");
    std::fs::write(&file, "").expect("written");
    let (status, log) = job_in(root, ("1", "1"), &file, &[]);
    assert_eq!(status, Some(1), "{log}");
    assert!(
        log.contains("a-file/flakes/") && log.contains(" could not be made"),
        "{log}"
    );
    std::fs::write(
        root.join("ci/machine-bound.tsv"),
        "# columns:\tcrate\ttarget\ttest\twhy\n\
         atomos-alpha\tlib/atomos_alpha\ttests::gone\tits why\n\
         atomos-gamma\ttest/away\t*\tits why\n",
    )
    .expect("written");
    let (status, log) = job(root, "1", "1");
    assert_eq!(status, Some(1), "{log}");
    assert!(
        log.contains("  FAIL  flakes: ci/machine-bound.tsv names atomos-alpha lib/atomos_alpha tests::gone, which the program does not list: take it off"),
        "{log}"
    );
    assert!(!log.contains("atomos-gamma"), "{log}");
    ran_git(root, &["checkout", "--", "ci/machine-bound.tsv"]);
    let lib = root.join("crates/atomos-alpha/src/lib.rs");
    std::fs::write(
        &lib,
        "//! A.\ncompile_error!(\"planted\");\n#[test]\nfn zone() {}\n",
    )
    .expect("written");
    let (status, log) = job(root, "1", "1");
    assert_eq!(status, Some(1), "{log}");
    assert!(
        log.contains("the tests could not be built: cargo ended with status 101"),
        "{log}"
    );
    // The library as committed, and a file of the crate that holds no test.
    std::fs::write(&lib, UNTOUCHED).expect("written");
    let extra = root.join("crates/atomos-alpha/src/extra.rs");
    std::fs::write(&extra, "").expect("written");
    let (status, log) = job(root, "1", "1");
    assert_eq!(status, Some(0), "{log}");
    assert!(
        log.contains("flakes: no test is added or edited since the base (")
            && log.contains(", HEAD as ATOMOS_AFFECTED_BASE names it): stage 3 repeats every test"),
        "{log}"
    );
    std::fs::remove_file(&extra).expect("removed");
    std::fs::write(root.join("ci/notes.tsv"), "a row\n").expect("written");
    let (status, log) = job(root, "1", "1");
    assert_eq!(status, Some(0), "{log}");
    assert!(
        log.contains(
            ", HEAD as ATOMOS_AFFECTED_BASE names it) is a crate's own: stage 3 repeats every test"
        ),
        "{log}"
    );
}

/// The process the program of `fifo`, a FIFO made here, says once it
/// runs, read in a thread of its own: the receiving end.
fn told_by(fifo: &Path) -> std::sync::mpsc::Receiver<std::io::Result<String>> {
    let made = Run::new("mkfifo")
        .args([fifo])
        .timeout(Timeout::Start)
        .output()
        .expect("ran");
    assert!(made.status.success(), "{made:?}");
    let (telling, told) = std::sync::mpsc::channel();
    let reading = fifo.to_path_buf();
    std::thread::spawn(move || {
        let _ = telling.send(std::fs::read_to_string(reading));
    });
    told
}

/// The job run in `root` on `program` alone (`ATOMOS_FLAKES_PROGRAMS`),
/// ended by `SIGTERM` once the program said its process on `told`: what
/// the job said, and that process -- taken by its descriptor as soon as it
/// was said, while it runs, so that its ID, reused once it is reaped,
/// names no other.
fn ended_while_it_runs(
    root: &Path,
    program: &str,
    told: &std::sync::mpsc::Receiver<std::io::Result<String>>,
) -> (String, Followed) {
    let run = root.join("run");
    std::fs::create_dir_all(&run).expect("made");
    let places = tmpfs_place();
    let mut kept = Kept::started(
        "env",
        [
            "-C".into(),
            root.as_os_str().to_owned(),
            // None of a run's own: the stage that runs this test may be
            // asked for a seed, and is drawn on the run's jobserver.
            "--unset=ATOMOS_FLAKES_SEED".into(),
            "--unset=ATOMOS_CI_JOBSERVER".into(),
            format!("ATOMOS_FLAKES_PROGRAMS=atomos-alpha {program}").into(),
            format!("CARGO={CARGO}").into(),
            format!("CARGO_TARGET_DIR={}", root.join("target").display()).into(),
            "ATOMOS_CI_TIER=feature".into(),
            "ATOMOS_CI_STRICT=0".into(),
            format!("ATOMOS_CI_RUN={}", run.display()).into(),
            format!("ATOMOS_CI_HISTORY={}", root.join("history").display()).into(),
            format!("ATOMOS_CI_DRIVER={PROGRAM}").into(),
            "ATOMOS_AFFECTED_BASE=HEAD".into(),
            "ATOMOS_FLAKES_ROWS=1".into(),
            "ATOMOS_FLAKES_ROUNDS=1".into(),
            format!("ATOMOS_FLAKES_PLACES={}", places.path().display()).into(),
            std::ffi::OsString::from(PROGRAM),
            "__job".into(),
            "flakes/rounds".into(),
        ],
    )
    .expect("started");
    let process = told
        .recv_timeout(Timeout::Build.duration())
        .unwrap_or_else(|error| {
            panic!("{program} said its process: {}", atomos_error::said(&error))
        })
        .expect("read");
    let process = Followed::of(process.trim().parse().expect("a process's ID")).expect("taken");
    let ended = Run::new("kill")
        .args(["-s", "TERM", &kept.id().to_string()])
        .timeout(Timeout::Start)
        .output()
        .expect("ran");
    assert!(ended.status.success(), "{ended:?}");
    let mut output = kept.said().expect("its output");
    let (telling, said) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut text = String::new();
        let _ = std::io::Read::read_to_string(&mut output, &mut text);
        let _ = telling.send(text);
    });
    let said = said
        .recv_timeout(Timeout::Start.duration())
        .expect("the job ended");
    (said, process)
}

/// Verifies: REQ-CI-655, REQ-CI-677. Technique: scenario, the run's end
/// while a test program runs, one that ends on `SIGTERM` and one deaf to
/// it, each in a run of its own. Oracle: specification -- the job, told to
/// end, ends the test program it runs, in a group of its own the run's end
/// does not reach, the deaf one a moment later, ends itself within the
/// run's grace, and counts the runs it made.
///
/// Each program is run by a job of its own: a job runs a quarter of its
/// processors' programs at a time, one where it has fewer than eight
/// (`atomos_ci::flakes`), and the processors are what Rust's
/// `available_parallelism` says -- the control group's `cpu.max` quota
/// among them. The flakes stage's starved round gives this test's group a
/// quota of 1 % of a processor in drawn windows, and a job started in one
/// ran one program at a time: the parked test, which never ends by itself,
/// held the deaf one from starting, and the test waited ten minutes for it
/// to say its process (timecompared's stage 2 of 2026-12-27, round 7:
/// "the deaf program said its process: Timeout"). A run of one program
/// starts it whatever the job's count.
#[test]
fn the_job_ends_its_programs_when_the_run_ends_it() {
    let directory = planted_workspace();
    let root = directory.path();
    let alpha = root.join("crates/atomos-alpha");
    let (fifo, deaf) = (alpha.join("parked"), alpha.join("deaf"));
    // A program that says its process, deaf to SIGTERM, then waits on a
    // FIFO it holds both ends of.
    std::fs::write(
        alpha.join("deaf.sh"),
        format!(
            "trap '' TERM\necho $$ > {deaf:?}\nexec 3<> {hold:?}\nread -r -u 3\n",
            hold = alpha.join("held")
        ),
    )
    .expect("written");
    let held = Run::new("mkfifo")
        .args([alpha.join("held")])
        .timeout(Timeout::Start)
        .output()
        .expect("ran");
    assert!(held.status.success(), "{held:?}");
    std::fs::create_dir_all(alpha.join("tests")).expect("made");
    std::fs::write(
        alpha.join("tests/deaf.rs"),
        "//! Deaf.\nuse std::os::unix::process::CommandExt as _;\nfn main() {\n    \
         let error = std::process::Command::new(\"bash\").arg(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/deaf.sh\")).exec();\n    \
         panic!(\"{error}\");\n}\n",
    )
    .expect("written");
    let manifest = alpha.join("Cargo.toml");
    let mut text = std::fs::read_to_string(&manifest).expect("read");
    text.push_str("\n[[test]]\nname = \"deaf\"\nharness = false\n");
    std::fs::write(&manifest, text).expect("written");
    let told_deaf = told_by(&deaf);
    let told_parked = told_by(&fifo);
    // A test that says its process to the test, then waits for nothing.
    std::fs::write(
        root.join("crates/atomos-alpha/src/lib.rs"),
        format!(
            "//! A.\n#[cfg(test)]\nmod tests {{\n    #[test]\n    fn parked() {{\n        \
             std::fs::write({fifo:?}, std::process::id().to_string()).expect(\"said\");\n        \
             loop {{\n            std::thread::park();\n        }}\n    }}\n}}\n"
        ),
    )
    .expect("written");
    for (program, told) in [("lib/atomos_alpha", told_parked), ("test/deaf", told_deaf)] {
        let (said, process) = ended_while_it_runs(root, program, &told);
        assert!(said.contains("flakes: 1 programs, "), "{said}");
        assert_eq!(
            process.ended_within(Duration::ZERO),
            Ok(true),
            "{program} ended with the job: {said}"
        );
    }
    // The runs the ended rounds made are counted all the same: the whole
    // program's; the named test's are no run of its program.
    counted(root, &["test/deaf"]);
}

/// That the kept count of the job run in `root` holds one run of each of
/// atomos-alpha's `targets` under row 1, and of no other of its targets.
fn counted(root: &Path, targets: &[&str]) {
    let kept = std::fs::read_to_string(root.join("target/flakes/runs.tsv")).expect("kept");
    assert_eq!(
        kept.lines()
            .filter(|line| line.contains("\tatomos-alpha\t"))
            .count(),
        targets.len(),
        "{kept}"
    );
    for target in targets {
        assert!(
            kept.lines()
                .any(|line| line.ends_with(&format!("\tatomos-alpha\t{target}\t1\t1"))),
            "{target}: {kept}"
        );
    }
}
