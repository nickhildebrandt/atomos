// SPDX-License-Identifier: Apache-2.0

//! The flakes stage (CONTRIBUTING §10, roadmap M0.100; the block
//! flakesbase), end to end through the driver's own program: a test
//! program started under a round's conditions (`cargo xtask flakes
//! enter`), the rounds over fixtures that each fail under one condition
//! alone -- the stage's breakers, which the contract stage ran in every
//! gate while the stage was the shell's -- and the scope a checkout gives
//! it, one without `main` and `develop` among them, as the release VM's
//! is. Technique: scenario tests with fault injection, one cause a
//! fixture; the oracle is the specification -- which round each fixture
//! fails in, and how it is named. Beside them, the budgets stage's start
//! of a budget's program, which takes the flakes stage's recording of how
//! cargo starts it.

mod common;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_ci::base::Baseless;
use atomos_ci::control_groups::Hierarchy;
use atomos_ci::flakes::bound::{Bound, Listed};
use atomos_ci::flakes::groups::Starving;
use atomos_ci::flakes::rounds::{Failure, Setting, Unit, rounds};
use atomos_ci::flakes::{Error, Scope, scope};
use atomos_ci::model::Tier;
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
/// the program's why with its numbers as `N` -- in which rounds of seven,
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
    // A test that fails one run in five: caught, in the fifth.
    ("fifth", "[ \"$times\" = 5 ]", "", &[("fifth", &[5])]),
    // Ends itself with the status of a condition that could not be set,
    // naming no test, in the first round: a failure of its own, not one
    // of the conditions, which `enter` says in a line of its own.
    (
        "own_status",
        "false",
        "if [ \"$times\" = 1 ]; then exit 125; fi",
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

/// The environment cargo started this test with: what the rounds start a
/// fixture with, as they start a test program with what cargo started it
/// with.
fn cargo_s() -> BTreeMap<String, String> {
    std::env::vars_os()
        .filter_map(|(name, value)| Some((name.into_string().ok()?, value.into_string().ok()?)))
        .collect()
}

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
                environment: cargo_s(),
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
    std::fs::create_dir_all(hierarchy.mount.join(SCOPE)).expect("made");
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
        rounds: 7,
        rows: (1..=7).collect(),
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
    };
    let mut said = Vec::new();
    let ran = rounds(&setting, &mut |line| said.push(line.to_owned())).expect("ran");
    assert_eq!(ran.whole, 7, "{said:#?}");
    assert_eq!(ran.cut, None);
    assert_eq!(said.len(), 7);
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
        zone.contains("\tin 5 of 7 rounds: 2 (one thread, Pacific/Kiritimati"),
        "{zone}"
    );
    assert!(zone.contains("\tits log: "), "{zone}");
    let two = lines
        .iter()
        .filter(|line| line.starts_with("flakes: fixtures test/two_ways: "))
        .count();
    assert_eq!(two, 2, "{lines:#?}");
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
    };
    let mut said = Vec::new();
    let ran = rounds(&setting, &mut |line| said.push(line.to_owned())).expect("ran");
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
        environment: cargo_s(),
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
    };
    let ran = rounds(&setting, &mut |_| {}).expect("ran");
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
                environment: cargo_s(),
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
    };
    let mut said = Vec::new();
    let ran = rounds(&setting, &mut |line| said.push(line.to_owned())).expect("ran");
    assert_eq!(ran.whole, 0);
    assert_eq!(ran.cut, Some((1, 1)), "{said:#?}");
    assert_eq!(ran.runs, [0, 1, 0], "{said:#?}");
    assert_eq!(ran.under[1], [1, 0, 0, 0, 0, 0, 0]);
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
    let ran = rounds(&spent, &mut |line| said.push(line.to_owned())).expect("ran");
    assert_eq!((ran.whole, ran.cut), (0, Some((1, 0))));
    assert_eq!(said, ["round 1 of 3: not begun, the budget spent"]);
    assert_eq!(ran.runs, [0, 0, 0]);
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
        environment: cargo_s(),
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
        };
        match rounds(&setting, &mut |_| {}) {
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
    (exec 3<>/dev/tcp/127.0.0.1/9) 2>&1 | grep -o 'Connection refused\\|Network is unreachable'\n\
    echo \"${ATOMOS_SYSROOT-unset} ${OUT_DIR-unset}\"\n";

/// Verifies: REQ-CI-655, REQ-CI-660, REQ-CI-6140. Technique: scenario
/// through the driver's own program. Oracle: what the program reads of
/// itself -- the
/// mask, the zone, the ports, no capability, the environment it was
/// started with handed on whole, cargo's variables and its
/// configuration's among them, and the loopback up, which refuses a
/// connection rather than being unreachable.
#[test]
fn a_program_starts_with_every_condition_of_its_round() {
    let root = tempfile::tempdir().expect("a directory of the test's own");
    let probe = root.path().join("probe");
    atomos_testkit::executable::write(&probe, PROBE, 0o755);
    let said = Run::new(PROGRAM)
        .args([
            "flakes",
            "enter",
            "--umask",
            "002",
            "--network",
            "40000-40100",
        ])
        .args(["--zone", "Asia/Kathmandu", "--"])
        .args([&probe])
        .env("CARGO_MANIFEST_DIR", root.path())
        .env("CARGO_PKG_NAME", "atomos-probe")
        .env("ATOMOS_SYSROOT", root.path().join("sysroot"))
        .env("OUT_DIR", root.path().join("out"))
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
    assert_eq!(lines[5], "Connection refused", "{text}");
    // Counted from the end: the shell may say the refused connection on
    // more than one line.
    assert_eq!(
        lines.last().copied().unwrap_or_default(),
        format!(
            "{} {}",
            root.path().join("sysroot").display(),
            root.path().join("out").display()
        ),
        "{text}"
    );
    // On the machine's network, the ports are the machine's.
    let machine = Run::new(PROGRAM)
        .args(["flakes", "enter", "--umask", "022", "--"])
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
    // Named no condition and handed none of cargo's variables: its own
    // zone, and nothing of cargo's -- nothing fixed over what it was
    // started with, and nothing added.
    let bare = Run::new(PROGRAM)
        .args(["flakes", "enter", "--"])
        .args([&probe])
        .env("TZ", "Etc/GMT-3")
        .env_remove("CARGO_MANIFEST_DIR")
        .env_remove("CARGO_PKG_NAME")
        .env_remove("ATOMOS_SYSROOT")
        .env_remove("OUT_DIR")
        .timeout(Timeout::Start)
        .output()
        .expect("ran");
    let text = String::from_utf8_lossy(&bare.stdout);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.get(1), Some(&"Etc/GMT-3"), "{text}");
    assert_eq!(lines.get(4), Some(&" "), "{text}");
    assert_eq!(lines.last(), Some(&"unset unset"), "{text}");
}

/// A probe of what a program inherits, said a line each: its descriptors,
/// as `ls` lists them -- its own directory's among them, 3 -- and the
/// jobserver's variables, `-` where one is not set.
const INHERITED: &str = "#!/bin/bash\n\
    echo $(ls /proc/self/fd)\n\
    echo \"${CARGO_MAKEFLAGS--} ${MAKEFLAGS--} ${MFLAGS--}\"\n";

/// Verifies: REQ-CI-6083. Technique: scenario through the driver's own
/// program, started holding the run's jobserver open on exec, with its
/// variables, as it inherits them from the job that starts the rounds.
/// Oracle: specification -- the program starts with the standard streams
/// alone and no jobserver, nothing of the driver's beside its
/// conditions.
#[test]
fn a_program_starts_with_the_standard_streams_alone_and_no_jobserver() {
    let root = tempfile::tempdir().expect("a directory of the test's own");
    let probe = root.path().join("probe");
    atomos_testkit::executable::write(&probe, INHERITED, 0o755);
    let path = root.path().join("log");
    let log = std::fs::File::create(&path).expect("made");
    let jobserver = jobserver::Client::new(2).expect("a jobserver");
    let mut started = atomos_ci::process::Program::new(PROGRAM)
        .args(["flakes", "enter", "--umask", "022", "--"])
        .arg(&probe)
        .start(&log, Some(&jobserver))
        .expect("started");
    assert_eq!(
        started
            .wait(Timeout::Start.duration(), None)
            .expect("waited"),
        atomos_ci::process::Waited::Exited(atomos_ci::process::Exit::Code(0))
    );
    let said = std::fs::read_to_string(&path).expect("read");
    assert_eq!(said, "0 1 2 3\n- - -\n");
}

/// Verifies: REQ-CI-448. Technique: fault injection -- a condition that
/// cannot be set, and words out of their form. Oracle: specification --
/// the program never started, the status the stage reads as such, and
/// why said.
#[test]
fn a_condition_that_cannot_be_set_starts_nothing_and_says_why() {
    let root = tempfile::tempdir().expect("a directory of the test's own");
    let started = root.path().join("started");
    let said = Run::new(PROGRAM)
        .args(["flakes", "enter", "--group"])
        .args([root.path().join("no-group")])
        .args(["--", "/usr/bin/touch"])
        .args([&started])
        .stderr_to_stdout()
        .timeout(Timeout::Start)
        .output()
        .expect("ran");
    assert_eq!(said.status.code(), Some(125), "{said:?}");
    let text = String::from_utf8_lossy(&said.stdout);
    assert!(text.contains("could not be moved into its group"), "{text}");
    assert!(!started.exists());
    let usage = Run::new(PROGRAM)
        .args(["flakes", "rounds"])
        .stderr_to_stdout()
        .timeout(Timeout::Start)
        .output()
        .expect("ran");
    assert_eq!(usage.status.code(), Some(3), "{usage:?}");
    let refused = Run::new(PROGRAM)
        .args(["flakes", "enter", "--umask", "9", "--", "/bin/true"])
        .stderr_to_stdout()
        .timeout(Timeout::Start)
        .output()
        .expect("ran");
    assert_eq!(refused.status.code(), Some(125), "{refused:?}");
    assert!(String::from_utf8_lossy(&refused.stdout).contains("\"9\" is no mask of permissions"));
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
/// neither `main` nor `develop`, detached at its last -- the crates'
/// manifests, then a change of `crates/atomos-alpha`, then one of
/// `crates/atomos-beta` and `ci/`.
fn detached_checkout() -> tempfile::TempDir {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path();
    for krate in ["atomos-alpha", "atomos-beta"] {
        std::fs::create_dir_all(root.join("crates").join(krate).join("src")).expect("made");
        std::fs::write(root.join("crates").join(krate).join("Cargo.toml"), "").expect("written");
    }
    std::fs::create_dir_all(root.join("ci")).expect("made");
    ran_git(root, &["init", "-q", "-b", "bundle"]);
    ran_git(root, &["config", "user.email", "tests@atomos.invalid"]);
    ran_git(root, &["config", "user.name", "tests"]);
    ran_git(root, &["add", "-A"]);
    ran_git(root, &["commit", "-q", "-m", "the crates' manifests"]);
    std::fs::write(root.join("crates/atomos-alpha/src/lib.rs"), "").expect("written");
    ran_git(root, &["add", "-A"]);
    ran_git(root, &["commit", "-q", "-m", "one"]);
    std::fs::write(root.join("crates/atomos-beta/src/lib.rs"), "").expect("written");
    std::fs::write(root.join("ci/list.tsv"), "").expect("written");
    ran_git(root, &["add", "-A"]);
    ran_git(root, &["commit", "-q", "-m", "two"]);
    ran_git(root, &["checkout", "-q", "--detach"]);
    directory
}

/// Verifies: REQ-CI-655, REQ-CI-656, REQ-CI-654 (archreview-r41 R41-4).
/// Technique: scenario over a checkout without `main` or `develop`.
/// Oracle: specification -- the release tier's scope is every crate,
/// asked of no branch; another tier's is the crates the change since the
/// driver's base touches, said with the base; a change no crate holds
/// repeats nothing; a base named that is no commit, and none named where
/// no `develop` is there to part from, are refused, saying why.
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
    let (changed, why) = scope(root, Tier::Feature, Some("HEAD~1")).expect("a scope");
    assert_eq!(changed, Scope::Crates(vec!["atomos-beta".to_owned()]));
    let parent = common::commit_of(root, "HEAD~1");
    assert_eq!(
        why,
        format!(
            "the crates changed since the base ({parent}, HEAD~1 as ATOMOS_AFFECTED_BASE names \
             it): atomos-beta"
        )
    );
    let (every, _) = scope(root, Tier::Feature, Some("HEAD~1~1")).expect("a scope");
    assert_eq!(
        every,
        Scope::Crates(vec!["atomos-alpha".to_owned(), "atomos-beta".to_owned()])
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
    // An untracked file of a crate is the crate's change.
    std::fs::write(root.join("crates/atomos-alpha/src/new.rs"), "").expect("written");
    assert_eq!(
        scope(root, Tier::Commit, Some("HEAD"))
            .ok()
            .map(|(scope, _)| scope),
        Some(Scope::Crates(vec!["atomos-alpha".to_owned()]))
    );
}

/// The cargo that built the tests, which builds the planted workspace's.
const CARGO: &str = env!("CARGO");

/// A workspace planted for the job: `atomos-alpha`, a library whose one
/// test holds that the zone is UTC, and `atomos-beta`, untouched; the
/// machine-bound list, empty; its lock written by the real cargo, every
/// file committed, then `atomos-alpha` changed in the tree.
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
        (
            "crates/atomos-alpha/src/lib.rs",
            "//! A.\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn zone() {\n        assert_eq!(std::env::var(\"TZ\").as_deref(), Ok(\"UTC\"));\n    }\n}\n".to_owned(),
        ),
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
    ran_git(root, &["init", "-q", "-b", "bundle"]);
    ran_git(root, &["config", "user.email", "tests@atomos.invalid"]);
    ran_git(root, &["config", "user.name", "tests"]);
    ran_git(root, &["add", "-A"]);
    ran_git(root, &["commit", "-q", "-m", "one"]);
    std::fs::write(root.join("crates/atomos-alpha/src/extra.rs"), "").expect("written");
    directory
}

/// The job run in `root` as a run of the feature tier starts it, with
/// `rows` and `rounds`: its status and its log.
fn job(root: &Path, rows: &str, rounds: &str) -> (Option<i32>, String) {
    job_in(root, (rows, rounds), &root.join("target"), &[])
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
    let said = Run::new(PROGRAM)
        .args(["job", "flakes/rounds"])
        .current_dir(root)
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
        // asked for a seed or programs.
        .env_remove("ATOMOS_FLAKES_SEED")
        .env_remove("ATOMOS_FLAKES_PROGRAMS")
        // Nor a build script's directory the cargo that runs this test
        // might have been given: cargo gives none to a test program.
        .env_remove("OUT_DIR");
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

/// Verifies: REQ-CI-655, REQ-CI-447, REQ-CI-677. Technique: scenario
/// through the job on a workspace of the test's own. Oracle:
/// specification -- the crates the change touches are built and repeated,
/// the others not; the run says its numbers and adds its runs to the kept
/// count, and a run that names no rows starts with the row least run; a
/// test that holds under one row and fails under another fails the job,
/// named with its round and its conditions; rows outside the table, and no
/// count of rounds, are refused.
#[test]
fn the_job_repeats_the_tests_of_the_crates_a_change_touches() {
    let directory = planted_workspace();
    let root = directory.path();
    let (status, log) = job(root, "1", "2");
    assert_eq!(status, Some(0), "{log}");
    assert!(
        log.contains("flakes: the crates changed since the base (")
            && log.contains(", HEAD as ATOMOS_AFFECTED_BASE names it): atomos-alpha"),
        "{log}"
    );
    assert!(log.contains("flakes: 1 programs, "), "{log}");
    assert!(
        log.contains("round 2 of 2 (row 1: threads as processors, UTC, umask 022): 0 failure(s)"),
        "{log}"
    );
    assert!(
        log.contains("flakes: 2 of 2 round(s) of 1 programs within 20 min: each program ran 2 to 2 times, which rules out no failure rate"),
        "{log}"
    );
    let kept = std::fs::read_to_string(root.join("target/flakes/runs.tsv")).expect("kept");
    assert!(
        kept.lines()
            .any(|line| line.ends_with("\tatomos-alpha\tlib/atomos_alpha\t1\t2")),
        "{kept}"
    );
    // Rows named by none: the least run first, row 1 last.
    let (_, log) = job(root, "", "1");
    assert!(
        log.contains(" under rows 2 3 4 5 6 7 1 in turn, ")
            && log.contains("round 1 of 1 (row 2: one thread"),
        "{log}"
    );
    let (status, log) = job(root, "1,2", "2");
    assert_eq!(status, Some(1), "{log}");
    assert!(
        log.contains("  FAIL  flakes: atomos-alpha lib/atomos_alpha tests::zone\tin 1 of 2 rounds: 2 (one thread, Pacific/Kiritimati"),
        "{log}"
    );
    let (status, log) = job(root, "8", "2");
    assert_eq!(status, Some(1), "{log}");
    assert!(
        log.contains("ATOMOS_FLAKES_ROWS names \"8\", no row: the rows are 1 to 7"),
        "{log}"
    );
    let (status, log) = job(root, "1", "none");
    assert_eq!(status, Some(1), "{log}");
    assert!(
        log.contains("ATOMOS_FLAKES_ROUNDS is \"none\", no count of rounds"),
        "{log}"
    );
}

/// Verifies: REQ-CI-655, REQ-CI-6140. Technique: scenario through the job
/// on a workspace of the test's own, whose cargo configuration gives a
/// relative value, a forced one over the caller's, a plain one and an
/// unforced one the caller's outranks, and whose changed crates are one
/// with a build script and one without. Oracle: cargo's own rules for
/// what it gives a test program it runs (The Cargo Book, "Configuration",
/// `[env]`), and no `OUT_DIR`, which cargo gives a build script and the
/// compile alone (measured with cargo 1.101: none at run time, build
/// script or none) -- each planted test holds that it was given what
/// cargo gives it, and passes in every round.
#[test]
fn each_program_is_given_what_cargo_gives_it() {
    let directory = planted_workspace();
    let root = directory.path();
    for (path, text) in [
        (
            ".cargo/config.toml",
            "[env]\n\
             PLANTED_RELATIVE = { value = \"data\", relative = true }\n\
             PLANTED_FORCED = { value = \"the configuration's\", force = true }\n\
             PLANTED_PLAIN = \"plain\"\n\
             PLANTED_UNFORCED = \"the configuration's\"\n",
        ),
        (
            "crates/atomos-alpha/build.rs",
            "//! Builds.\nfn main() {}\n",
        ),
        (
            "crates/atomos-alpha/src/lib.rs",
            "//! A.\n#[cfg(test)]\nmod tests {\n    \
             use std::path::Path;\n    \
             #[test]\n    fn given() {\n        \
             let root = Path::new(env!(\"CARGO_MANIFEST_DIR\")).parent().and_then(Path::parent).expect(\"the root\");\n        \
             assert_eq!(std::env::var_os(\"PLANTED_RELATIVE\"), Some(root.join(\"data\").into_os_string()));\n        \
             assert_eq!(std::env::var(\"PLANTED_FORCED\").as_deref(), Ok(\"the configuration's\"));\n        \
             assert_eq!(std::env::var(\"PLANTED_PLAIN\").as_deref(), Ok(\"plain\"));\n        \
             assert_eq!(std::env::var(\"PLANTED_UNFORCED\").as_deref(), Ok(\"the caller's\"));\n        \
             assert_eq!(std::env::var_os(\"OUT_DIR\"), None);\n        \
             assert!(!env!(\"OUT_DIR\").is_empty());\n    \
             }\n}\n",
        ),
        (
            "crates/atomos-beta/src/lib.rs",
            "//! B.\n#[cfg(test)]\nmod tests {\n    \
             #[test]\n    fn given() {\n        \
             assert_eq!(std::env::var(\"PLANTED_PLAIN\").as_deref(), Ok(\"plain\"));\n        \
             assert_eq!(std::env::var_os(\"OUT_DIR\"), None);\n    \
             }\n}\n",
        ),
    ] {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
        std::fs::write(path, text).expect("written");
    }
    let (status, log) = job_in(
        root,
        ("1,2", "2"),
        &root.join("target"),
        &[
            ("PLANTED_FORCED", "the caller's"),
            ("PLANTED_UNFORCED", "the caller's"),
        ],
    );
    assert_eq!(status, Some(0), "{log}");
    assert!(log.contains("flakes: 2 programs, "), "{log}");
    assert!(
        log.contains(
            "round 2 of 2 (row 2: one thread, Pacific/Kiritimati (UTC+14), umask 002): 0 failure(s)"
        ),
        "{log}"
    );
}

/// Verifies: REQ-CI-6086, REQ-CI-6140. Technique: scenario through the
/// budgets stage's
/// work on a workspace of the test's own, cargo's runner the driver's own
/// program, the machine said quiet: a configuration whose `[env]` gives a
/// relative value and a plain one, and a table whose one absolute budget's
/// test reads them. Oracle: cargo's own rules for what it gives a test
/// program it runs (The Cargo Book, "Configuration", `[env]`) -- the
/// budget's test holds that it was given both, and the machine said
/// reserved over them, and the stage passes.
#[test]
fn a_budget_s_program_is_given_what_cargo_gives_it() {
    let directory = planted_workspace();
    let root = directory.path();
    let row = format!(
        "planted\tthe work's processor time\tprocessor-seconds\t\
         test:atomos-alpha/test/speed/the_work\tcpu-gate\t<= 0.01\t\
         the runs alone on their core\t{}\t0427\tSTD-PERF-03\t\
         crates/atomos-testkit/src/budget/mod.rs::fails\tten ms\n",
        atomos_conformance::budgets::ABSOLUTE
    );
    for (path, text) in [
        (
            ".cargo/config.toml".to_owned(),
            "[env]\n\
             PLANTED_RELATIVE = { value = \"data\", relative = true }\n\
             PLANTED_PLAIN = \"plain\"\n"
                .to_owned(),
        ),
        (
            "crates/atomos-alpha/tests/speed.rs".to_owned(),
            "//! S.\nuse std::path::Path;\n\
             #[test]\nfn the_work() {\n    \
             let root = Path::new(env!(\"CARGO_MANIFEST_DIR\")).parent().and_then(Path::parent).expect(\"the root\");\n    \
             assert_eq!(std::env::var_os(\"PLANTED_RELATIVE\"), Some(root.join(\"data\").into_os_string()));\n    \
             assert_eq!(std::env::var(\"PLANTED_PLAIN\").as_deref(), Ok(\"plain\"));\n    \
             assert_eq!(std::env::var(\"ATOMOS_RESERVED_MACHINE\").as_deref(), Ok(\"1\"));\n\
             }\n"
                .to_owned(),
        ),
        (
            atomos_conformance::budgets::LIST.to_owned(),
            format!(
                "# The budgets.\n# kind: data\n# columns:\t{}\n{row}",
                atomos_conformance::budgets::COLUMNS.join("\t")
            ),
        ),
    ] {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
        std::fs::write(path, text).expect("written");
    }
    let recording = tempfile::tempdir().expect("a directory of the recording's own");
    let file = recording.path().join("recorded");
    let cargo =
        atomos_ci::process::Program::new(CARGO).env("CARGO_TARGET_DIR", root.join("target"));
    let mut said = Vec::new();
    let outcome = atomos_ci::budgets::ran(
        root,
        &cargo,
        std::time::Instant::now() + Timeout::Build.duration(),
        &mut |line| said.push(line.to_owned()),
        &mut |_, _| {
            Ok(atomos_ci::budgets::quiet::Window {
                busy: 0,
                busiest: Vec::new(),
            })
        },
        &mut |root, cargo, until, say| {
            atomos_ci::budgets::built(
                root,
                cargo,
                until,
                Some(atomos_ci::flakes::Recorder {
                    driver: Path::new(PROGRAM),
                    file: &file,
                }),
                say,
            )
        },
    );
    assert_eq!(outcome, atomos_ci::run::Outcome::Passed, "{said:#?}");
    assert!(
        said.iter().any(|line| line
            .starts_with("== atomos-alpha test/speed the_work on a machine reserved for it")),
        "{said:#?}"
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
/// crate's own repeats nothing and passes.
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
    let kept = std::fs::read_to_string(&lib).expect("read");
    std::fs::write(&lib, "//! A.\ncompile_error!(\"planted\");\n").expect("written");
    let (status, log) = job(root, "1", "1");
    assert_eq!(status, Some(1), "{log}");
    assert!(
        log.contains("the tests could not be built: cargo ended with status 101"),
        "{log}"
    );
    std::fs::write(&lib, kept).expect("written");
    std::fs::remove_file(root.join("crates/atomos-alpha/src/extra.rs")).expect("removed");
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

/// Verifies: REQ-CI-655, REQ-CI-677. Technique: scenario, the run's end
/// while two test programs run, one deaf to `SIGTERM`. Oracle:
/// specification -- the job, told to end, ends the test programs it runs,
/// groups of their own the run's end does not reach, the deaf one a moment
/// later, ends itself within the run's grace, and counts the runs it
/// made.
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
    let run = root.join("run");
    std::fs::create_dir_all(&run).expect("made");
    let mut kept = Kept::started(
        "env",
        [
            "-C".into(),
            root.as_os_str().to_owned(),
            // None of a run's own: the stage that runs this test may be
            // asked for a seed or programs.
            "-u".into(),
            "ATOMOS_FLAKES_SEED".into(),
            "-u".into(),
            "ATOMOS_FLAKES_PROGRAMS".into(),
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
            std::ffi::OsString::from(PROGRAM),
            "job".into(),
            "flakes/rounds".into(),
        ],
    )
    .expect("started");
    let parked = told_parked
        .recv_timeout(Timeout::Build.duration())
        .expect("the test said its process")
        .expect("read");
    let deaf = told_deaf
        .recv_timeout(Timeout::Build.duration())
        .expect("the deaf program said its process")
        .expect("read");
    let ended = Run::new("kill")
        .args(["-s", "TERM", &kept.id().to_string()])
        .timeout(Timeout::Start)
        .output()
        .expect("ran");
    assert!(ended.status.success(), "{ended:?}");
    let mut output = kept.said().expect("its output");
    let (telling, told) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut said = String::new();
        let _ = std::io::Read::read_to_string(&mut output, &mut said);
        let _ = telling.send(said);
    });
    let said = told
        .recv_timeout(Timeout::Start.duration())
        .expect("the job ended");
    assert!(said.contains("flakes: 2 programs, "), "{said}");
    for process in [parked, deaf] {
        assert!(
            !Path::new("/proc").join(process.trim()).exists(),
            "{process} runs on: {said}"
        );
    }
    // The runs the ended rounds made are counted all the same.
    counted(root, &["lib/atomos_alpha", "test/deaf"]);
}

/// That the kept count of the job run in `root` holds one run of each of
/// atomos-alpha's `targets` under row 1.
fn counted(root: &Path, targets: &[&str]) {
    let kept = std::fs::read_to_string(root.join("target/flakes/runs.tsv")).expect("kept");
    for target in targets {
        assert!(
            kept.lines()
                .any(|line| line.ends_with(&format!("\tatomos-alpha\t{target}\t1\t1"))),
            "{target}: {kept}"
        );
    }
}
