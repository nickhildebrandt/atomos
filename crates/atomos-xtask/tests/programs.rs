// SPDX-License-Identifier: Apache-2.0

//! The runner of a test step's programs (decision 0144), end to end through
//! the driver's own program, `cargo xtask __programs`: planted programs
//! recorded as cargo records them, run side by side, each in the network
//! the rules give it. Each test is one of the rules 0144's "Status" section
//! names, which the first runner's breakers held: the order of the output,
//! a failure named, a program past its deadline ended with its group, the
//! slowest first, a binary built again refused, the times and cores kept,
//! the history's lock, the tree's deadline, a history that cannot be
//! written, the bond to the runner, the networks, a signal ending every
//! group, and each failure of the machine the runner tells apart, made by
//! the kernel refusing a call (`strace -e inject`) or a file in the way.
//! Each is a scenario over its requirement, one cause each.

mod common;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write as _;
use std::os::fd::AsRawFd as _;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use atomos_ci::programs::kept::keys_of;
use atomos_ci::programs::recorded::{self, Recorded};
use atomos_syscall_process::locked::{self, Locked};
use atomos_syscall_process::process::{Pid, Signal, kill_process, kill_process_group};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

use common::Said;

/// The driver's program, as cargo built it for these tests.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-xtask");

/// The header of `ci/machine-bound.tsv`, which declares its columns: a list
/// of no row is this alone.
const MACHINE_BOUND: &str = "# kind: data\n# columns:\tcrate\ttarget\ttest\twhy\n";

/// The header of `ci/forking-tests.tsv`, which declares its columns: a
/// list of no row is this alone.
const FORKING: &str = "# kind: data\n# columns:\tcrate\ttarget\ttest\tfeatures\twhy\n";

/// A list of the tests that start a process that names none, beside the
/// test's other files in `directory`.
fn no_forking(directory: &Path) -> String {
    let list = directory.join("forking-tests.tsv");
    std::fs::write(&list, FORKING).expect("the list of the tests that start a process");
    list.display().to_string()
}

/// A directory of the test's own.
fn directory() -> tempfile::TempDir {
    tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory of the test's own")
}

/// The environment a planted program is recorded with: its name, the
/// path, and where an instrumented driver writes its counters.
fn environment(name: &str) -> BTreeMap<String, String> {
    let mut environment = BTreeMap::from([
        ("PATH".to_owned(), "/usr/bin:/bin".to_owned()),
        ("PLANTED".to_owned(), name.to_owned()),
    ]);
    if let Ok(profile) = std::env::var("LLVM_PROFILE_FILE") {
        environment.insert("LLVM_PROFILE_FILE".to_owned(), profile);
    }
    environment
}

/// `scripts`, each a program `/bin/sh -c <script> <name><index>` in
/// `directory`, recorded as the step `name`.
fn plant(directory: &Path, name: &str, scripts: &[&str]) -> PathBuf {
    let programs: Vec<Recorded> = scripts
        .iter()
        .enumerate()
        .map(|(index, script)| {
            Recorded::new(
                "/bin/sh".to_owned(),
                vec![
                    "-c".to_owned(),
                    (*script).to_owned(),
                    format!("{name}{index}"),
                ],
                directory.display().to_string(),
                environment(&format!("{name}{index}")),
            )
        })
        .collect();
    let path = directory.join(format!("{name}.recorded"));
    recorded::write(&path, &programs).expect("recorded");
    path
}

/// A step of a run: its deadline in seconds, its recording, its network.
struct Step<'a> {
    deadline: u32,
    recorded: &'a Path,
    network: &'a str,
}

/// The step `recorded`, of a deadline of a minute, in networks of its
/// programs' own.
fn step(recorded: &Path) -> Step<'_> {
    Step {
        deadline: 60,
        recorded,
        network: "own",
    }
}

/// What a run says of its steps.
struct StepsRan {
    said: Said,
    /// Each step's `.done`, its words, and its `.ran`.
    steps: Vec<(Vec<String>, String)>,
}

/// The words of `__programs run`: `jobs` at once, the deadlines between
/// `floor` and `ceiling`, the histories `history` and `times`, writing to
/// `results`, with the lists `bound` and `forking`, each by its name, and
/// no jobserver: a test's runner is started outside a run.
fn run_words(
    jobs: &str,
    floor: &str,
    ceiling: &str,
    [history, times, results, bound, forking]: [&str; 5],
) -> Vec<String> {
    [
        "__programs",
        "run",
        "--jobs",
        jobs,
        "--floor",
        floor,
        "--ceiling",
        ceiling,
        "--history",
        history,
        "--timings",
        times,
        "--tier",
        "feature",
        "--commit",
        "planted",
        "--results",
        results,
        "--machine-bound",
        bound,
        "--jobserver",
        "none",
        "--forking",
        forking,
    ]
    .iter()
    .map(|word| (*word).to_owned())
    .collect()
}

/// The words of `__programs run` for `jobs` at once over the histories
/// `history` and `times`, writing to `results`, with the list `bound` and
/// a list of the tests that start a process beside it that names none.
fn arguments(
    jobs: &str,
    history: &Path,
    times: &Path,
    results: &Path,
    bound: &Path,
) -> Vec<String> {
    let forking = no_forking(bound.parent().unwrap_or(results));
    let [history, times, results, bound] =
        [history, times, results, bound].map(|path| path.display().to_string());
    run_words(
        jobs,
        "1",
        "1800",
        [&history, &times, &results, &bound, &forking],
    )
}

/// What the driver said, handed `arguments` and the input `input`.
fn driven(arguments: &[String], input: &str) -> Said {
    Run::new(PROGRAM)
        .args(arguments)
        .stdin(input.to_owned())
        .output()
        .expect("ran")
        .into()
}

/// `words` as the driver is handed them.
fn owned(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| (*word).to_owned()).collect()
}

/// The steps' lines, as `ci/legacy.sh` hands them.
fn lines(steps: &[Step<'_>]) -> String {
    let mut lines = String::new();
    for (number, step) in steps.iter().enumerate() {
        let _ = writeln!(
            lines,
            "{number}\t{}\t{}\t{}",
            step.deadline,
            step.recorded.display(),
            step.network
        );
    }
    lines
}

/// `steps` run `jobs` at once, the machine's history at `history`, the
/// list of the tests bound to the machine `bound`.
fn steps_ran(root: &Path, jobs: &str, history: &Path, steps: &[Step<'_>], bound: &str) -> StepsRan {
    steps_ran_within(root, jobs, "1800", history, steps, [bound, ""])
}

/// `steps` run as [`steps_ran`] runs them, the bound of a program never
/// measured -- and the most a hang raises a deadline to -- `ceiling`
/// seconds, the rows of the list of the tests bound to the machine `bound`
/// and of the list of those that start a process `forking`.
fn steps_ran_within(
    root: &Path,
    jobs: &str,
    ceiling: &str,
    history: &Path,
    steps: &[Step<'_>],
    [bound, forking]: [&str; 2],
) -> StepsRan {
    let results = tempfile::tempdir_in(root).expect("a directory of the run's");
    let list = results.path().join("machine-bound.tsv");
    std::fs::write(&list, format!("{MACHINE_BOUND}{bound}")).expect("the list");
    let starting = results.path().join("forking-tests.tsv");
    std::fs::write(&starting, format!("{FORKING}{forking}")).expect("the list");
    let [history, times, written, list, starting] = [
        history.to_owned(),
        results.path().join("times"),
        results.path().to_owned(),
        list,
        starting,
    ]
    .map(|path| path.display().to_string());
    let said: Said = Run::new(PROGRAM)
        .args(run_words(
            jobs,
            "1",
            ceiling,
            [&history, &times, &written, &list, &starting],
        ))
        .stdin(lines(steps))
        .timeout(Timeout::Start)
        .output()
        .expect("the run")
        .into();
    let steps = (0..steps.len())
        .map(|number| {
            let done = std::fs::read_to_string(results.path().join(format!("{number}.done")))
                .unwrap_or_default();
            let log = std::fs::read_to_string(results.path().join(format!("{number}.ran")))
                .unwrap_or_default();
            (done.split_whitespace().map(str::to_owned).collect(), log)
        })
        .collect();
    StepsRan { said, steps }
}

/// The ID a planted program wrote to the named pipe `pipe`.
fn told(pipe: &Path) -> u32 {
    atomos_testkit::told::told("a planted program's ID", pipe, Timeout::Start)
        .trim()
        .parse()
        .expect("an ID")
}

/// Where a runner the test starts by hand says what it says: a file in
/// `directory` for each of its two streams, so that nothing of it reaches
/// this test program's own, which a CI job's log holds whole and its
/// verdict reads (CONTRIBUTING §6b, REQ-CI-6115); read back by
/// [`runner_wrote`].
fn streams(directory: &Path) -> (std::fs::File, std::fs::File) {
    let made = |name: &str| std::fs::File::create(directory.join(name)).expect("made");
    (made("runner.out"), made("runner.err"))
}

/// What a runner given [`streams`] in `directory` wrote, on its standard
/// output and then on its standard error.
fn runner_wrote(directory: &Path) -> String {
    ["runner.out", "runner.err"]
        .iter()
        .map(|name| std::fs::read_to_string(directory.join(name)).expect("read"))
        .collect()
}

/// Whether the process `process` ends within a minute.
fn ends(process: u32) -> bool {
    atomos_testkit::processes::ended_within(process, Timeout::Start.duration()).expect("waited")
}

/// A planted program a step is to cut at its deadline: one that runs on
/// until it is cut. The runner sees a program past its deadline at a look
/// of its own, which a loaded machine holds up: a program of three seconds
/// held to two ended before the look that was to cut it, and was passed
/// (2026-12-29, a gate under load, `ok 6.6 3.6 2 60`).
const UNTIL_CUT: &str = "sleep 600";

/// The deadline, in seconds, of the steps whose programs run past it:
/// long enough that a planted program has written its child's ID by then
/// on a loaded machine.
const PAST: u32 = 3;

/// The key the runner keeps a planted program `/bin/sh` handed
/// `arguments` under.
fn kept_key(arguments: &[String]) -> String {
    keys_of(&[("/bin/sh", arguments, None)]).remove(0)
}

/// The ID a planted program wrote to the file `file`, read once the run
/// that started it has ended.
fn written_id(file: &Path) -> u32 {
    std::fs::read_to_string(file)
        .unwrap_or_else(|error| {
            panic!(
                "the planted program wrote no ID to {}: {}",
                file.display(),
                atomos_error::said(&error)
            )
        })
        .trim()
        .parse()
        .expect("an ID")
}

/// Verifies: REQ-CI-612. Technique: scenario. Oracle: specification.
/// Two steps, one passing and one failing: each program's output in
/// cargo's order, the failure named as cargo names it, and each run kept.
#[test]
fn every_program_runs_as_recorded_its_output_in_cargo_s_order_and_a_failure_named() {
    let root = directory();
    let passing = plant(
        root.path(),
        "passing",
        &[
            "echo \"test result: ok. 2 passed; $PLANTED in $(pwd)\"",
            "echo \"test result: ok. 1 passed; $PLANTED\"",
        ],
    );
    let failing = plant(
        root.path(),
        "failing",
        &["echo 'test result: FAILED. 0 passed; 1 failed'; exit 101"],
    );
    let run = steps_ran(
        root.path(),
        "4",
        &root.path().join("history"),
        &[step(&passing), step(&failing)],
        "",
    );
    assert_eq!(run.said.code, Some(0), "{}", run.said.all());
    let (done, log) = &run.steps[0];
    assert_eq!(
        (
            done[0].as_str(),
            done[3].as_str(),
            done[5].as_str(),
            done[6].as_str(),
            done[7].as_str()
        ),
        ("ok", "2", "-", "0", "-")
    );
    assert_eq!(
        log,
        &format!(
            "     Running /bin/sh\ntest result: ok. 2 passed; passing0 in {}\n     Running /bin/sh\ntest result: ok. 1 passed; passing1\n",
            root.path().display()
        )
    );
    let (done, log) = &run.steps[1];
    assert_eq!(done[0], "failed");
    assert!(
        log.ends_with("error: test failed: /bin/sh of its package ended with status 101\n"),
        "{log}"
    );
    // Both programs' runs and the failure kept, a line each.
    let kept = std::fs::read_to_string(root.path().join("history")).expect("the history");
    let results: Vec<&str> = kept
        .lines()
        .filter_map(|line| line.split('\t').nth(4))
        .collect();
    assert_eq!(results.iter().filter(|result| **result == "ok").count(), 2);
    assert_eq!(
        results.iter().filter(|result| **result == "failed").count(),
        1
    );
}

/// Verifies: REQ-CI-612. Technique: scenario. Oracle: specification.
/// A program past its deadline: the step hung, the program's log named,
/// the deadline and what it was drawn from said, and a process of its group deaf to the end asked of
/// it -- the program itself ended by it -- killed with it.
#[test]
fn a_program_past_its_deadline_is_ended_with_its_group_and_named() {
    let root = directory();
    let orphan = root.path().join("orphan");
    let hanging = plant(
        root.path(),
        "hanging",
        &[&format!(
            "(trap '' TERM; exec sleep 600) & echo $! > {}; echo 'test hangs ... '; wait",
            orphan.display()
        )],
    );
    let run = steps_ran(
        root.path(),
        "4",
        &root.path().join("history"),
        &[Step {
            deadline: PAST,
            recorded: &hanging,
            network: "own",
        }],
        "",
    );
    let (done, log) = &run.steps[0];
    assert_eq!(done[0], "hung", "{log}");
    assert_ne!(done[7], "-");
    assert_eq!(done[4], PAST.to_string());
    // What its deadline was drawn from: never run, and its step's, below
    // the half hour (roadmap M0.465).
    assert_eq!(
        done[8..].join(" "),
        "never measured here; its step's deadline, the most it is given"
    );
    assert!(
        ends(written_id(&orphan)),
        "a process of the ended program's group ran on"
    );
}

/// Verifies: REQ-CI-612. Technique: scenario. Oracle: specification.
/// A program the tree never ran (decision 0144 point 4 as amended
/// 2026-12-26), longer than the half hour -- two seconds here: left to its
/// end where the machine's history holds a passing run of it in another
/// tier that asks for more, and kept as passed; cut at the half hour where
/// nothing measured it, and its deadline said so. The one nothing measured
/// runs on until it is cut ([`UNTIL_CUT`]).
#[test]
fn a_program_the_machine_measured_longer_is_left_to_its_end() {
    let root = directory();
    let scripts = ["sleep 3", UNTIL_CUT];
    let slow = plant(root.path(), "slow", &scripts);
    let key = |index: usize| {
        kept_key(&[
            "-c".to_owned(),
            scripts[index].to_owned(),
            format!("slow{index}"),
        ])
    };
    let results = tempfile::tempdir_in(root.path()).expect("a directory of the run's");
    let machine = root.path().join("machine");
    std::fs::write(
        &machine,
        format!("1\trelease\tplanted\t10.0\tok\t0.10\t{}\n", key(0)),
    )
    .expect("the machine's history");
    let list = results.path().join("machine-bound.tsv");
    std::fs::write(&list, MACHINE_BOUND).expect("the list");
    let [history, times, written, bound] = [
        machine.clone(),
        results.path().join("times"),
        results.path().to_owned(),
        list,
    ]
    .map(|path| path.display().to_string());
    let forking = no_forking(results.path());
    let said: Said = Run::new(PROGRAM)
        .args(run_words(
            "2",
            "1",
            "2",
            [&history, &times, &written, &bound, &forking],
        ))
        .stdin(lines(&[step(&slow)]))
        .timeout(Timeout::Start)
        .output()
        .expect("the run")
        .into();
    assert_eq!(said.code, Some(0), "{}", said.all());
    let done = std::fs::read_to_string(results.path().join("0.done")).expect("said");
    let words: Vec<&str> = done.split_whitespace().collect();
    assert_eq!(words[0], "hung", "{done}");
    assert!(words[7].ends_with("/0.1.program"), "{done}");
    assert_eq!(done.lines().nth(1), Some("never measured here"), "{done}");
    // The one the machine measured left to its end: kept as passed.
    let kept = std::fs::read_to_string(&machine).expect("the machine's history");
    let passed = kept.lines().any(|line| {
        let fields: Vec<&str> = line.split('\t').collect();
        fields.get(1) == Some(&"feature")
            && fields.get(4) == Some(&"ok")
            && fields.get(6) == Some(&key(0).as_str())
    });
    assert!(passed, "{kept}");
}

/// Verifies: REQ-CI-612. Technique: scenario. Oracle: specification.
/// A machine without its history (decision 0144 point 4 as amended
/// 2026-12-26): two programs longer than the half hour -- two seconds
/// here -- that the tree measured, one in another tier and one in its
/// history of another machine, each left to its end and kept as passed;
/// a third that nothing measured cut at the half hour, and its deadline
/// said so, running on until it is ([`UNTIL_CUT`]).
#[test]
fn a_machine_without_its_history_leaves_a_program_the_tree_measured_longer_to_its_end() {
    let root = directory();
    let scripts = ["sleep 3", "sleep 3", UNTIL_CUT];
    let slow = plant(root.path(), "slow", &scripts);
    let key = |index: usize| {
        kept_key(&[
            "-c".to_owned(),
            scripts[index].to_owned(),
            format!("slow{index}"),
        ])
    };
    let results = tempfile::tempdir_in(root.path()).expect("a directory of the run's");
    let machines = results.path().join("test-times");
    let own = machines.join("this").join("programs.tsv");
    let other = machines.join("other").join("programs.tsv");
    for (history, tier, index) in [(&own, "release", 0), (&other, "feature", 1)] {
        std::fs::create_dir_all(history.parent().expect("its machine's")).expect("a machine's");
        std::fs::write(
            history,
            format!("1\t{tier}\tplanted\t10.0\tok\t0.10\t{}\n", key(index)),
        )
        .expect("a history");
    }
    let list = results.path().join("machine-bound.tsv");
    std::fs::write(&list, MACHINE_BOUND).expect("the list");
    let [history, times, written, bound] = [
        root.path().join("no-history"),
        own.clone(),
        results.path().to_owned(),
        list,
    ]
    .map(|path| path.display().to_string());
    let forking = no_forking(results.path());
    let said: Said = Run::new(PROGRAM)
        .args(run_words(
            "3",
            "1",
            "2",
            [&history, &times, &written, &bound, &forking],
        ))
        .stdin(lines(&[step(&slow)]))
        .timeout(Timeout::Start)
        .output()
        .expect("the run")
        .into();
    assert_eq!(said.code, Some(0), "{}", said.all());
    let done = std::fs::read_to_string(results.path().join("0.done")).expect("said");
    let words: Vec<&str> = done.split_whitespace().collect();
    assert_eq!(words[0], "hung", "{done}");
    assert!(words[7].ends_with("/0.2.program"), "{done}");
    assert_eq!(done.lines().nth(1), Some("never measured here"), "{done}");
    // Both left to their end: kept as passed in this tier.
    let kept = std::fs::read_to_string(&own).expect("the tree's history");
    for index in [0, 1] {
        let passed = kept.lines().any(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            fields.get(1) == Some(&"feature")
                && fields.get(4) == Some(&"ok")
                && fields.get(6) == Some(&key(index).as_str())
        });
        assert!(passed, "slow{index} in {kept}");
    }
}

/// Verifies: REQ-CI-612. Technique: scenario. Oracle: specification.
/// Two programs of one step past their deadlines, one at a time: the
/// step names the first that was late.
#[test]
fn of_two_programs_past_their_deadlines_the_first_late_is_named() {
    let root = directory();
    let hanging = plant(
        root.path(),
        "hanging",
        &["exec sleep 600", "exec sleep 600"],
    );
    let run = steps_ran(
        root.path(),
        "1",
        &root.path().join("history"),
        &[Step {
            deadline: PAST,
            recorded: &hanging,
            network: "machine",
        }],
        "",
    );
    let (done, log) = &run.steps[0];
    assert_eq!(done[0], "hung", "{log}");
    assert_eq!(done[3], "2", "{log}");
    assert!(done[7].ends_with("/0.0.program"), "{done:?}");
    // Each kept, after its output, what its group was doing before the
    // first signal: its sleep asleep, and the last lines it had said.
    for what in [
        "== what it was doing when its deadline of ",
        "(sleep): state S, ",
        "== the last 1 line(s) it had said then:\n  >      Running /bin/sh\n",
    ] {
        assert_eq!(log.matches(what).count(), 2, "{what:?} in {log}");
    }
}

/// Verifies: REQ-CI-612. Technique: scenario. Oracle: specification.
/// A program deaf to `SIGTERM`: killed with its group no sooner than a
/// grace after its deadline, and not long after.
#[test]
fn a_program_deaf_to_its_end_is_killed_with_its_group_a_grace_later() {
    let root = directory();
    let orphan = root.path().join("orphan");
    let stubborn = plant(
        root.path(),
        "stubborn",
        &[&format!(
            "trap '' TERM; sleep 600 & echo $! > {}; wait",
            orphan.display()
        )],
    );
    let began = Instant::now();
    let run = steps_ran(
        root.path(),
        "1",
        &root.path().join("history"),
        &[Step {
            deadline: PAST,
            recorded: &stubborn,
            network: "machine",
        }],
        "",
    );
    let took = began.elapsed();
    assert_eq!(run.steps[0].0[0], "hung", "{}", run.steps[0].1);
    // Its deadline, then the grace (atomos_syscall_process::supervision::GRACE) it ignored:
    // never sooner, and not half a minute later.
    let killed = Duration::from_secs(u64::from(PAST)) + atomos_syscall_process::supervision::GRACE;
    assert!(
        took >= killed && took < killed + Timeout::Answer.duration(),
        "the run took {took:?}"
    );
    assert!(ends(written_id(&orphan)), "a process deaf to TERM ran on");
}

/// Verifies: REQ-CI-611. Technique: scenario. Oracle: specification.
/// Three programs of known medians, one at a time: the slowest first.
#[test]
fn the_slowest_starts_first() {
    let root = directory();
    let order = root.path().join("order");
    let scripts: Vec<String> = (0..3)
        .map(|index| format!("echo ordered{index} >> {}", order.display()))
        .collect();
    let history = root.path().join("timed");
    let mut kept = String::new();
    for (index, seconds) in [1.0, 9.0, 5.0].iter().enumerate() {
        let key = kept_key(&[
            "-c".to_owned(),
            scripts[index].clone(),
            format!("ordered{index}"),
        ]);
        let _ = writeln!(kept, "1\tfeature\tplanted\t{seconds}\tok\t0.10\t{key}");
    }
    std::fs::write(&history, kept).expect("the history");
    let ordered = plant(
        root.path(),
        "ordered",
        &scripts.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    let run = steps_ran(root.path(), "1", &history, &[step(&ordered)], "");
    assert_eq!(run.said.code, Some(0), "{}", run.said.all());
    let started = std::fs::read_to_string(&order).expect("the order");
    assert_eq!(
        started.split_whitespace().collect::<Vec<_>>(),
        ["ordered1", "ordered2", "ordered0"]
    );
}

/// Verifies: REQ-CI-610. Technique: scenario. Oracle: observation.
/// A binary of the crate linked anew after its program was recorded:
/// `stale` names the recording, `again` refuses it, and `run` starts no
/// stage of the program and keeps no time of it.
#[test]
fn a_binary_built_again_since_it_was_recorded_is_refused_and_its_program_not_started() {
    let root = directory();
    let binary = root.path().join("binary");
    std::fs::write(&binary, "the first build\n").expect("a build");
    let linked = root.path().join("linked");
    let said: Said = Run::new(PROGRAM)
        .args(["__programs", "record"])
        .args([&linked, Path::new("/bin/true")])
        .env("CARGO_BIN_EXE_binary", &binary)
        .current_dir(root.path())
        .output()
        .expect("recorded")
        .into();
    assert_eq!(said.code, Some(0), "{}", said.all());
    let stale = |paths: &[&Path]| -> Said {
        Run::new(PROGRAM)
            .args(["__programs", "stale"])
            .args(paths)
            .output()
            .expect("asked")
            .into()
    };
    assert_eq!(stale(&[&linked]).output, "");
    std::fs::write(root.path().join("binary.next"), "another build\n").expect("a build");
    atomos_syscall_process::replacement::moved(
        atomos_syscall_process::replacement::Name::path(&root.path().join("binary.next")),
        atomos_syscall_process::replacement::Name::path(&binary),
        atomos_syscall_process::replacement::Existing::Replaced,
    )
    .expect("linked anew");
    assert_eq!(stale(&[&linked]).output, format!("{}\n", linked.display()));
    let nothing = root.path().join("nothing");
    std::fs::write(&nothing, "").expect("no arguments");
    let refused = root.path().join("refused");
    let said: Said = Run::new(PROGRAM)
        .args(["__programs", "again"])
        .args([&linked, &nothing, &refused, &nothing])
        .output()
        .expect("asked")
        .into();
    assert_eq!(said.code, Some(1));
    assert!(
        said.errors.contains("was built again since"),
        "{}",
        said.all()
    );
    assert!(!refused.exists());
    let run = steps_ran(
        root.path(),
        "1",
        &root.path().join("history"),
        &[step(&linked)],
        "",
    );
    let (done, log) = &run.steps[0];
    assert_eq!(done[0], "failed");
    assert!(
        log.contains(&format!(
            "not started: {} was built again",
            binary.display()
        )),
        "{log}"
    );
    assert!(log.ends_with("ended with status 126\n"), "{log}");
    // Refused before it started: no run of it is kept.
    assert_eq!(
        std::fs::read_to_string(root.path().join("history")).unwrap_or_default(),
        ""
    );
    let unreadable = stale(&[&root.path().join("none")]);
    assert_eq!(unreadable.code, Some(1), "{}", unreadable.all());
}

/// Verifies: REQ-CI-610. Technique: scenario. Oracle: specification.
/// What cargo hands its runner noted whole, taken again with other
/// arguments, and a recording that cannot be written refused.
#[test]
fn what_cargo_hands_its_runner_is_noted_whole_and_taken_again_with_other_arguments() {
    let root = directory();
    let noted = root.path().join("noted");
    let said: Said = Run::new(PROGRAM)
        .args(["__programs", "record"])
        .args([
            noted.as_os_str(),
            "/bin/true".as_ref(),
            "--exact".as_ref(),
            "a".as_ref(),
        ])
        .env("PLANTED", "noted")
        .current_dir(root.path())
        .output()
        .expect("recorded")
        .into();
    assert_eq!(said.code, Some(0), "{}", said.all());
    let seen = recorded::read(&noted).expect("read back");
    assert_eq!(seen[0].program, "/bin/true");
    assert_eq!(seen[0].arguments, ["--exact", "a"]);
    assert_eq!(Path::new(&seen[0].directory), root.path());
    assert_eq!(
        seen[0].environment.get("PLANTED").map(String::as_str),
        Some("noted")
    );
    let handed = root.path().join("handed");
    std::fs::write(&handed, b"--exact\0a\0").expect("handed");
    let handing = root.path().join("handing");
    std::fs::write(&handing, b"b\0").expect("handing");
    let to = root.path().join("to");
    let said: Said = Run::new(PROGRAM)
        .args(["__programs", "again"])
        .args([&noted, &handed, &to, &handing])
        .output()
        .expect("taken again")
        .into();
    assert_eq!(said.code, Some(0), "{}", said.all());
    assert_eq!(recorded::read(&to).expect("read back")[0].arguments, ["b"]);
    // What cargo handed, or hands, not there; and nowhere to write to.
    let nowhere = root.path().join("no-such");
    let beneath = root.path().join("to").join("again");
    for (handed, handing, to, named) in [
        (&nowhere, &handing, &to, &nowhere),
        (&handed, &nowhere, &to, &nowhere),
        (&handed, &handing, &beneath, &beneath),
    ] {
        let said: Said = Run::new(PROGRAM)
            .args(["__programs", "again"])
            .args([&noted, handed, to, handing])
            .output()
            .expect("taken again")
            .into();
        assert_eq!(said.code, Some(1), "{}", said.all());
        assert!(
            said.errors
                .contains(&format!("{} could not be", named.display())),
            "{}",
            said.all()
        );
    }
    let said: Said = Run::new(PROGRAM)
        .args(["__programs", "record", "/proc/no-such/noted", "/bin/true"])
        .output()
        .expect("asked")
        .into();
    assert_eq!(said.code, Some(1));
    assert!(
        said.errors.contains("could not be written"),
        "{}",
        said.all()
    );
}

/// Verifies: REQ-CI-614. Technique: scenario. Oracle: observation.
/// A program that keeps a core busy: the processor time kept against the
/// ticks the kernel counted for it.
#[test]
fn the_cores_a_program_kept_busy_are_kept_with_its_time() {
    let root = directory();
    // Its own processor time, as the kernel counts it, in clock ticks.
    let busy = plant(
        root.path(),
        "busy",
        &["i=0; while [ $i -lt 400000 ]; do i=$((i + 1)); done; \
           read -r stat < /proc/$$/stat; set -- ${stat#*) }; echo \"ticks $((${12} + ${13}))\""],
    );
    let history = root.path().join("busy");
    let run = steps_ran(root.path(), "1", &history, &[step(&busy)], "");
    let ticks: f64 = run.steps[0]
        .1
        .lines()
        .find_map(|line| line.strip_prefix("ticks "))
        .and_then(|ticks| ticks.parse().ok())
        .expect("the program's ticks");
    let kept = std::fs::read_to_string(&history).expect("the history");
    let fields: Vec<&str> = kept.trim_end().split('\t').collect();
    let seconds: f64 = fields[3].parse().expect("seconds");
    let cores: f64 = fields[5].parse().expect("cores");
    // The shell's own ticks, against the program's whole processor time:
    // the shell is all of it, but the namespace's stages, a few
    // milliseconds, a clock tick each side, and the history's rounding --
    // the seconds to a tenth, the cores to a hundredth of the seconds.
    let measured = seconds * cores;
    let own = ticks / 100.0;
    assert!(
        (measured - own).abs() <= 0.05 + own * 0.25 + 0.005 * seconds,
        "kept {measured:.3} s of the processor, the program counted {own:.3} s: {kept}"
    );
}

/// Verifies: REQ-CI-610. Technique: partition. Oracle: specification.
/// A program file that is not there, on either network, and a directory
/// that is not there: the step failed with the shell's 126, why said, no
/// stage started and no time kept -- as Python's runner kept none.
#[test]
fn a_program_that_cannot_be_started_fails_its_step_saying_why() {
    let root = directory();
    let missing = root.path().join("missing.recorded");
    let program = Recorded::new(
        root.path().join("no-such-program").display().to_string(),
        Vec::new(),
        root.path().display().to_string(),
        environment("missing"),
    );
    recorded::write(&missing, std::slice::from_ref(&program)).expect("recorded");
    let run = steps_ran(
        root.path(),
        "1",
        &root.path().join("history"),
        &[
            Step {
                deadline: 60,
                recorded: &missing,
                network: "machine",
            },
            step(&missing),
        ],
        "",
    );
    for (number, network) in [
        (0, "on the machine's network"),
        (1, "in a network of its own"),
    ] {
        let (done, log) = &run.steps[number];
        assert_eq!(done[0], "failed");
        assert!(
            log.contains(&format!(
                "the program could not be started {network}: {} is no file this user may run",
                program.program
            )),
            "{log}"
        );
        assert!(log.ends_with("ended with status 126\n"), "{log}");
    }
    // Not started: no run of it is kept.
    assert_eq!(
        std::fs::read_to_string(root.path().join("history")).unwrap_or_default(),
        ""
    );
    // A directory no program can start in fails before any stage of its.
    let nowhere = root.path().join("nowhere.recorded");
    let mut elsewhere = program;
    elsewhere.program = "/bin/true".to_owned();
    elsewhere.directory = root.path().join("none").display().to_string();
    recorded::write(&nowhere, &[elsewhere]).expect("recorded");
    let run = steps_ran(
        root.path(),
        "1",
        &root.path().join("history"),
        &[step(&nowhere)],
        "",
    );
    assert!(
        run.steps[0]
            .1
            .contains("the program could not be started in a network of its own"),
        "{}",
        run.steps[0].1
    );
    assert_eq!(
        std::fs::read_to_string(root.path().join("history")).unwrap_or_default(),
        ""
    );
}

/// Verifies: REQ-CI-614. Technique: state-transition. Oracle: observation.
/// The history's lock held by another: the steps' files written, the
/// history not, until the lock is let go.
#[test]
fn the_machine_s_history_is_written_under_its_lock() {
    let root = directory();
    let history = root.path().join("locked");
    let quick = plant(root.path(), "quick", &["true"]);
    let results = root.path().join("results");
    std::fs::create_dir(&results).expect("results");
    let list = root.path().join("machine-bound.tsv");
    std::fs::write(&list, MACHINE_BOUND).expect("the list");
    let lock = Locked::exclusive(
        locked::opened(Path::new(&format!("{}.lock", history.display())), true).expect("opened"),
    )
    .expect("held");
    let (out, errors) = streams(root.path());
    let mut writer = atomos_testkit::run::command(PROGRAM)
        .args(arguments(
            "1",
            &history,
            &results.join("times"),
            &results,
            &list,
        ))
        .stdin(Stdio::piped())
        .stdout(out)
        .stderr(errors)
        .spawn()
        .expect("started");
    writer
        .stdin
        .take()
        .expect("its input")
        .write_all(lines(&[step(&quick)]).as_bytes())
        .expect("written");
    // The steps' files are written before the histories.
    assert!(atomos_testkit::watched::made(
        &results.join("0.done"),
        Timeout::Start.duration()
    ));
    assert_eq!(
        writer.try_wait().expect("asked"),
        None,
        "it did not wait for the lock"
    );
    assert_eq!(std::fs::read_to_string(&history).unwrap_or_default(), "");
    drop(lock);
    assert!(atomos_testkit::run::ended(&writer, Timeout::Start).expect("waited"));
    assert!(
        writer.wait().expect("waited").success(),
        "{}",
        runner_wrote(root.path())
    );
    assert_eq!(
        std::fs::read_to_string(&history)
            .expect("written")
            .lines()
            .count(),
        1
    );
}

/// Verifies: REQ-CI-612. Technique: scenario. Oracle: specification.
/// A program the machine's history knows as quick, in a tree that never
/// ran it: the bound of the never measured -- ten seconds here -- which
/// another tree's runs only lengthen, never shorten to three times theirs
/// or the floor (roadmap M0.465).
#[test]
fn a_program_s_deadline_is_its_tree_s_not_the_machine_s() {
    let root = directory();
    let script = "sleep 3; echo 'test result: ok. 1 passed;'";
    let slow = plant(root.path(), "slow", &[script]);
    let history = root.path().join("elsewhere");
    let key = kept_key(&["-c".to_owned(), script.to_owned(), "slow0".to_owned()]);
    std::fs::write(
        &history,
        format!("1\tfeature\tplanted\t0.1\tok\t0.10\t{key}\n").repeat(5),
    )
    .expect("the history");
    let run = steps_ran_within(root.path(), "1", "10", &history, &[step(&slow)], ["", ""]);
    assert_eq!(run.steps[0].0[0], "ok", "{}", run.steps[0].1);
}

/// Verifies: REQ-CI-612. Technique: scenario. Oracle: specification.
/// A program the tree never ran that hangs, its one passing run kept
/// elsewhere -- the machine's, in another tier -- of a second, beside a
/// run of it that failed and one that hung, each of a minute (decision
/// 0144 point 4 as amended 2026-12-26): cut at three times the passing
/// run, past the half hour of two seconds, its deadline said so; neither
/// the failed nor the hung run lengthens it to the minute it sleeps.
#[test]
fn a_hung_program_is_cut_at_three_times_its_one_run_kept_elsewhere() {
    let root = directory();
    let script = "sleep 60";
    let hanging = plant(root.path(), "hanging", &[script]);
    let history = root.path().join("elsewhere");
    let key = kept_key(&["-c".to_owned(), script.to_owned(), "hanging0".to_owned()]);
    std::fs::write(
        &history,
        format!(
            "1\trelease\tplanted\t1.0\tok\t0.10\t{key}\n\
             2\trelease\tplanted\t60.0\tfailed\t0.10\t{key}\n\
             3\trelease\tplanted\t60.0\thung\t0.10\t{key}\n"
        ),
    )
    .expect("the history");
    let run = steps_ran_within(root.path(), "1", "2", &history, &[step(&hanging)], ["", ""]);
    let (done, log) = &run.steps[0];
    assert_eq!(done[0], "hung", "{log}");
    assert_eq!(done[4], "3", "{done:?}");
    assert_eq!(
        done[8..].join(" "),
        "never measured here; three times what its one run kept elsewhere took"
    );
}

/// Verifies: REQ-CI-614. Technique: scenario. Oracle: specification.
/// A history beneath a file: said, and no step failed for it.
#[test]
fn a_history_that_cannot_be_written_fails_no_step_and_is_said() {
    let root = directory();
    let passing = plant(root.path(), "passing", &["true"]);
    let blocked = root.path().join("a-file");
    std::fs::write(&blocked, "").expect("a file");
    let run = steps_ran(
        root.path(),
        "1",
        &blocked.join("history"),
        &[step(&passing)],
        "",
    );
    assert_eq!(run.said.code, Some(0), "{}", run.said.all());
    assert_eq!(run.steps[0].0[0], "ok");
    assert!(
        run.said
            .errors
            .contains("the programs' times could not be kept in"),
        "{}",
        run.said.all()
    );
}

/// Verifies: REQ-CI-612. Technique: scenario. Oracle: observation.
/// The runner killed with `SIGKILL` while a program runs, on either
/// network: the program ends with it.
#[test]
fn a_runner_killed_outright_leaves_no_program_running() {
    let root = directory();
    let pipe = root.path().join("alive");
    atomos_testkit::told::pipe(&pipe);
    for network in ["own", "machine"] {
        let lone = plant(
            root.path(),
            &format!("lone-{network}"),
            &[&format!("echo $$ > {}; exec sleep 600", pipe.display())],
        );
        let results = tempfile::tempdir_in(root.path()).expect("results");
        let list = results.path().join("machine-bound.tsv");
        std::fs::write(&list, MACHINE_BOUND).expect("the list");
        let (out, errors) = streams(results.path());
        let mut runner = atomos_testkit::run::command(PROGRAM)
            .args(arguments(
                "1",
                &root.path().join("killed"),
                &results.path().join("times"),
                results.path(),
                &list,
            ))
            .stdin(Stdio::piped())
            .stdout(out)
            .stderr(errors)
            .spawn()
            .expect("started");
        runner
            .stdin
            .take()
            .expect("its input")
            .write_all(
                lines(&[Step {
                    deadline: 60,
                    recorded: &lone,
                    network,
                }])
                .as_bytes(),
            )
            .expect("written");
        let program = told(&pipe);
        runner.kill().expect("killed");
        assert!(atomos_testkit::run::ended(&runner, Timeout::Answer).expect("waited"));
        runner.wait().expect("reaped");
        assert!(
            ends(program),
            "the program outlived its runner on the {network} network: {}",
            runner_wrote(results.path())
        );
    }
}

/// Verifies: REQ-CI-612. Technique: scenario. Oracle: specification.
/// `SIGTERM` to the runner while one program, deaf to it, runs and another
/// waits: both steps said as ended, the waiting one as not started, every
/// group ended -- the deaf one killed a grace after it was asked -- no time
/// kept, and the run's status 128 and the signal's number.
#[test]
fn a_signal_ends_every_program_s_group_and_the_steps_are_said_as_ended() {
    let root = directory();
    let pipe = root.path().join("orphan");
    atomos_testkit::told::pipe(&pipe);
    let sleeping = plant(
        root.path(),
        "sleeping",
        &[&format!(
            "trap '' TERM; sleep 600 & echo $! > {}; wait",
            pipe.display()
        )],
    );
    let waiting = plant(root.path(), "waiting", &["true"]);
    let results = root.path().join("results");
    std::fs::create_dir(&results).expect("results");
    let list = root.path().join("machine-bound.tsv");
    std::fs::write(&list, MACHINE_BOUND).expect("the list");
    let history = root.path().join("history");
    // One at a time: the sleeping program first, as cargo started it,
    // and the other waits for it.
    let (out, errors) = streams(root.path());
    let mut runner = atomos_testkit::run::command(PROGRAM)
        .args(arguments(
            "1",
            &history,
            &results.join("times"),
            &results,
            &list,
        ))
        .stdin(Stdio::piped())
        .stdout(out)
        .stderr(errors)
        .spawn()
        .expect("started");
    runner
        .stdin
        .take()
        .expect("its input")
        .write_all(lines(&[step(&sleeping), step(&waiting)]).as_bytes())
        .expect("written");
    let orphan = told(&pipe);
    let pid = Pid::from_child(runner.id()).expect("an ID");
    kill_process(pid, Signal::TERM).expect("signalled");
    assert!(atomos_testkit::run::ended(&runner, Timeout::Start).expect("waited"));
    let status = runner.wait().expect("reaped");
    assert_eq!(
        status.code(),
        Some(128 + 15),
        "{}",
        runner_wrote(root.path())
    );
    for number in [0, 1] {
        let done = std::fs::read_to_string(results.join(format!("{number}.done"))).expect("said");
        assert!(done.starts_with("ended "), "{done}");
    }
    // The waiting step's words: nothing ran, nothing named, its one
    // program never started.
    assert_eq!(
        std::fs::read_to_string(results.join("1.done")).expect("said"),
        "ended 0.0 0.0 1 60 - 1 -\n"
    );
    let log = std::fs::read_to_string(results.join("1.ran")).expect("said");
    assert_eq!(
        log,
        "     Running /bin/sh\n(not started: the run was ended first)\n"
    );
    assert!(ends(orphan), "a program's group outlived the signal");
    // Cut short: no run of either is kept.
    assert_eq!(std::fs::read_to_string(&history).unwrap_or_default(), "");
}

/// A probe's report of where it ran: its network namespace, its arguments,
/// its cards, whether its loopback is up and its capabilities.
const PROBE: &str = "printf 'probe network=%s arguments=%s cards=%s loopback=%s capabilities=%s\\n' \
    \"$(readlink /proc/self/ns/net)\" \"$*\" \
    \"$(tail -n +3 /proc/self/net/dev | cut -d: -f1 | tr -d ' ' | tr '\\n' ',')\" \
    \"$(/usr/sbin/ip -o link show lo | grep -c 'LOOPBACK,UP')\" \
    \"$(grep CapEff /proc/self/status | cut -f2)\"";

/// What the probes of `log` said: a map of each field, a probe each.
fn probed(log: &str) -> Vec<BTreeMap<String, String>> {
    log.lines()
        .filter_map(|line| line.strip_prefix("probe "))
        .map(|line| {
            let mut fields = BTreeMap::new();
            let mut rest = line;
            for (name, next) in [
                ("network", " arguments="),
                ("arguments", " cards="),
                ("cards", " loopback="),
                ("loopback", " capabilities="),
            ] {
                let start = rest.find('=').map_or(0, |at| at + 1);
                let end = rest.find(next).unwrap_or(rest.len());
                fields.insert(name.to_owned(), rest[start..end].to_owned());
                rest = &rest[end..];
            }
            let capabilities = rest.rsplit('=').next().unwrap_or_default();
            fields.insert("capabilities".to_owned(), capabilities.to_owned());
            fields
        })
        .collect()
}

/// Verifies: REQ-CI-613. Technique: partition. Oracle: observation.
/// A probe of where it runs, in a network of its own, on the machine's,
/// bound whole and bound by one test: its namespace, cards, loopback and
/// capabilities, as the kernel says them.
#[test]
fn each_program_runs_in_a_network_of_its_own_but_what_needs_the_machine() {
    let root = directory();
    let machine = std::fs::read_link("/proc/self/ns/net")
        .expect("this network")
        .display()
        .to_string();
    // A test program of its own, as cargo names one: `probe-<hash>`.
    let file = root.path().join("probe-0123abcd");
    atomos_testkit::executable::write(&file, format!("#!/bin/sh\n{PROBE}\n"), 0o755);
    let probe = |name: &str, arguments: &[&str]| -> PathBuf {
        let words: Vec<String> = arguments.iter().map(|word| (*word).to_owned()).collect();
        let mut environment = environment(name);
        environment.insert("CARGO_PKG_NAME".to_owned(), "planted".to_owned());
        let program = Recorded::new(
            file.display().to_string(),
            words,
            root.path().display().to_string(),
            environment,
        );
        let path = root.path().join(format!("{name}.recorded"));
        recorded::write(&path, &[program]).expect("recorded");
        path
    };
    let history = root.path().join("history");
    // Its own: another namespace, the loopback alone and up, no capability.
    let own = steps_ran(root.path(), "2", &history, &[step(&probe("own", &[]))], "");
    let seen = probed(&own.steps[0].1);
    assert_eq!(seen.len(), 1, "{}", own.steps[0].1);
    assert_ne!(seen[0]["network"], machine);
    assert_eq!(seen[0]["cards"], "lo,");
    assert_eq!(seen[0]["loopback"], "1");
    assert_eq!(seen[0]["capabilities"], "0000000000000000");
    // A step on the machine's network runs there.
    let on = steps_ran(
        root.path(),
        "2",
        &history,
        &[Step {
            deadline: 60,
            recorded: &probe("machine", &[]),
            network: "machine",
        }],
        "",
    );
    assert_eq!(probed(&on.steps[0].1)[0]["network"], machine);
    // The binary `probe` of `planted`, bound whole, and bound by one test.
    let whole = steps_ran(
        root.path(),
        "2",
        &history,
        &[step(&probe("whole", &[]))],
        "planted\ttest/probe\t*\tneeds the machine\n",
    );
    assert_eq!(probed(&whole.steps[0].1)[0]["network"], machine);
    let one = steps_ran(
        root.path(),
        "2",
        &history,
        &[step(&probe("one", &[]))],
        "planted\ttest/probe\tfirst\tneeds the machine\n",
    );
    let seen = probed(&one.steps[0].1);
    assert_eq!(seen.len(), 2, "{}", one.steps[0].1);
    let (inside, outside): (Vec<_>, Vec<_>) =
        seen.iter().partition(|probe| probe["network"] != machine);
    assert_eq!(inside[0]["arguments"], "--skip first");
    assert_eq!(outside[0]["arguments"], "first --exact");
    assert_eq!(one.steps[0].0[3], "2", "two runs of the one program");
}

/// The stage, `__programs enter`, in `directory`, started by `prefix` and
/// handed `rest`.
fn entered_in(directory: &Path, prefix: &[&str], rest: &[&str]) -> Said {
    let words: Vec<&str> = prefix
        .iter()
        .copied()
        .chain([PROGRAM, "__programs", "enter"])
        .chain(rest.iter().copied())
        .collect();
    Run::new(words[0])
        .args(&words[1..])
        .current_dir(directory)
        .output()
        .expect("ran")
        .into()
}

/// Verifies: REQ-CI-613. Technique: partition. Oracle: observation.
/// The namespace's stage alone: the ports kept to their range, each reason
/// it starts nothing said with the shell's 126, and an inverted range
/// refused by the tree before the kernel is handed it.
#[test]
fn the_namespace_s_stage_keeps_the_ports_and_says_why_it_starts_nothing() {
    let root = directory();
    let entered = |prefix: &[&str], rest: &[&str]| entered_in(root.path(), prefix, rest);
    let unshare = [
        "/usr/bin/unshare",
        "--user",
        "--map-current-user",
        "--net",
        "--keep-caps",
        "--",
    ];
    let ports = entered(
        &unshare,
        &[
            "--network",
            "own",
            "--ports",
            "40000-41023",
            "--",
            "/bin/cat",
            "/proc/sys/net/ipv4/ip_local_port_range",
        ],
    );
    assert_eq!(ports.code, Some(0), "{}", ports.all());
    assert_eq!(
        ports.output.split_whitespace().collect::<Vec<_>>(),
        ["40000", "41023"]
    );
    // A range the kernel refuses -- below its first unprivileged port --,
    // the stage bound to this test as its runner, its parent.
    let runner = std::process::id().to_string();
    let refused = entered(
        &unshare,
        &[
            "--runner",
            &runner,
            "--network",
            "own",
            "--ports",
            "1-2",
            "--",
            "/bin/true",
        ],
    );
    assert_eq!(refused.code, Some(126), "{}", refused.all());
    assert!(
        refused
            .output
            .contains("ip_local_port_range could not be written"),
        "{}",
        refused.all()
    );
    // Outside a namespace of its own the loopback is not its to bring up; a
    // runner that is not its parent ended first; a program that is not
    // there.
    for (words, said) in [
        (
            &["--network", "own", "--", "/bin/true"][..],
            "could not be started in a network of its own: /usr/sbin/ip link set lo up ended with status",
        ),
        (
            &["--runner", "1", "--network", "machine", "--", "/bin/true"],
            "its runner ended before it started",
        ),
        (
            &["--network", "machine", "--", "/no-such-program"],
            "the program could not be started: No such file or directory",
        ),
    ] {
        let unstarted = entered(&[], words);
        assert_eq!(unstarted.code, Some(126), "{words:?}: {}", unstarted.all());
        assert!(
            unstarted.output.contains(said),
            "{words:?}: {}",
            unstarted.all()
        );
    }
    for misused in [
        &["--network", "world", "--", "/bin/true"][..],
        &[
            "--network",
            "own",
            "--ports",
            "41023-40000",
            "--",
            "/bin/true",
        ],
        &[
            "--network",
            "machine",
            "--ports",
            "40000-41023",
            "--",
            "/bin/true",
        ],
    ] {
        let misused = entered(&[], misused);
        assert_eq!(misused.code, Some(3), "{}", misused.all());
    }
}

/// Verifies: REQ-CI-613, REQ-CI-672. Technique: fault-injection. Oracle:
/// observation. What the stage needs, each taken from it, said with the
/// shell's 126.
#[test]
fn the_stage_says_which_of_its_needs_it_lacks() {
    let root = directory();
    // What the stage needs, which a mount namespace of this test's own
    // covers: `ip`, which brings the loopback up, and the last stage,
    // `setpriv`, each a file nobody can run, every stage before it having
    // run; and the kernel's lists of children, under a `/proc` that is none.
    for (mount, network, said) in [
        (
            "--bind /dev/null /usr/sbin/ip",
            "own",
            "network of its own: /usr/sbin/ip",
        ),
        (
            "--bind /dev/null /usr/bin/setpriv",
            "own",
            "the program could not be started: Permission denied",
        ),
        (
            "-t tmpfs none /proc",
            "machine",
            "this kernel lists no task's children (CONFIG_PROC_CHILDREN)",
        ),
    ] {
        let script = format!("/usr/bin/mount {mount} && exec \"$0\" \"$@\"");
        let covered = entered_in(
            root.path(),
            &[
                "/usr/bin/unshare",
                "--user",
                "--map-root-user",
                "--net",
                "--mount",
                "--",
                "/bin/sh",
                "-c",
                &script,
            ],
            &["--network", network, "--", "/bin/true"],
        );
        assert_eq!(covered.code, Some(126), "{mount}: {}", covered.all());
        assert!(covered.output.contains(said), "{mount}: {}", covered.all());
    }
}

/// Verifies: REQ-CI-611. Technique: partition. Oracle: specification.
/// Each input the runner cannot read -- a count, the list, a step's
/// line, a recording -- refused, saying why.
#[test]
fn the_runner_refuses_what_it_cannot_read_saying_why() {
    let root = directory();
    let list = root.path().join("machine-bound.tsv");
    std::fs::write(&list, MACHINE_BOUND).expect("the list");
    let list = list.display().to_string();
    let history = root.path().join("history").display().to_string();
    let results = root.path().display().to_string();
    let forking = no_forking(root.path());
    let run = |jobs: &str, list: &str, input: &str| {
        driven(
            &run_words(
                jobs,
                "1",
                "1800",
                [&history, &history, &results, list, &forking],
            ),
            input,
        )
    };
    // A count the tree refuses, and one it reads that the runner does.
    let many = run("many", &list, "");
    assert_eq!(many.code, Some(3));
    assert!(
        many.errors
            .contains("invalid argument 'many' for '--jobs': not a decimal number"),
        "{}",
        many.all()
    );
    let none = run("0", &list, "");
    assert_eq!(none.code, Some(1));
    assert!(
        none.errors
            .contains("the programs at once is 0, not a count of at least 1"),
        "{}",
        none.all()
    );
    let unread = run("1", "/no-such-list", "");
    assert_eq!(unread.code, Some(1));
    assert!(
        unread.errors.contains("/no-such-list could not be read"),
        "{}",
        unread.all()
    );
    let line = run("1", &list, "0\t60\n");
    assert_eq!(line.code, Some(1));
    assert!(line.errors.contains("names no step"), "{}", line.all());
    let recording = run("1", &list, "0\t60\t/no-such-recording\n");
    assert_eq!(recording.code, Some(1));
    assert!(
        recording
            .errors
            .contains("/no-such-recording could not be read"),
        "{}",
        recording.all()
    );
    assert_eq!(run("1", &list, "").code, Some(0));
    let usage = driven(&owned(&["__programs", "nothing"]), "");
    // The run's values each named: one positional, as before, is refused.
    let positional = driven(&owned(&["__programs", "run", "1"]), "");
    assert_eq!(positional.code, Some(3), "{}", positional.all());
    assert_eq!(usage.code, Some(3));
    assert!(
        usage.errors.contains("unknown command 'nothing'")
            && usage
                .errors
                .contains("Try 'cargo xtask __programs --help' for more information."),
        "{}",
        usage.all()
    );
    let again = driven(
        &owned(&["__programs", "again", "/none", "/none", "/none", "/none"]),
        "",
    );
    assert_eq!(again.code, Some(1));
    // The deadline of a history's floor and ceiling held: counts the
    // tree refuses.
    for (floor, ceiling) in [("soon", "1800"), ("1", "-1")] {
        let refused = driven(
            &run_words(
                "1",
                floor,
                ceiling,
                [&history, &history, &results, &list, &forking],
            ),
            "",
        );
        assert_eq!(refused.code, Some(3), "{}", refused.all());
        assert!(
            refused.errors.contains("not a decimal number"),
            "{}",
            refused.all()
        );
    }
}

/// Verifies: REQ-CI-610. Technique: partition. Oracle: specification.
/// What cargo's runner cannot note as text -- a variable, a directory --
/// and a directory that no longer has a name: refused, saying which,
/// and nothing recorded.
#[test]
fn what_is_no_text_or_has_no_name_is_not_recorded() {
    let root = directory();
    let noted = root.path().join("noted");
    let record = |run: Run| -> Said {
        run.args(["__programs", "record"])
            .args([noted.as_os_str(), "/bin/true".as_ref()])
            .output()
            .expect("asked")
            .into()
    };
    let variable = record(
        Run::new(PROGRAM)
            .env("PLANTED", std::ffi::OsStr::from_bytes(b"\xff"))
            .current_dir(root.path()),
    );
    assert_eq!(variable.code, Some(1), "{}", variable.all());
    assert!(
        variable
            .errors
            .contains("the variable PLANTED is no UTF-8 text, and a recording holds text"),
        "{}",
        variable.all()
    );
    let unnamed = root.path().join(std::ffi::OsStr::from_bytes(b"\xff"));
    std::fs::create_dir(&unnamed).expect("a directory");
    let directory_said = record(Run::new(PROGRAM).current_dir(&unnamed));
    assert_eq!(directory_said.code, Some(1), "{}", directory_said.all());
    assert!(
        directory_said.errors.contains("is no UTF-8 text"),
        "{}",
        directory_said.all()
    );
    // A directory removed while held open: the runner is started in it
    // through this process's descriptor of it, and the kernel names it
    // no more (getcwd(3): ENOENT).
    let gone = root.path().join("gone");
    std::fs::create_dir(&gone).expect("a directory");
    let held = std::fs::File::open(&gone).expect("held");
    std::fs::remove_dir(&gone).expect("removed");
    let nameless =
        record(Run::new(PROGRAM).current_dir(format!("/proc/self/fd/{}", held.as_raw_fd())));
    assert_eq!(nameless.code, Some(1), "{}", nameless.all());
    assert!(
        nameless
            .errors
            .contains(". could not be named as the directory cargo started its runner in"),
        "{}",
        nameless.all()
    );
    assert!(!noted.exists());
}

/// Verifies: REQ-CI-613. Technique: scenario. Oracle: observation.
/// A runner started with a descriptor left open across its start, as
/// ci/legacy.sh is with the CI's jobserver: the runner holds it, its
/// program does not.
#[test]
fn a_program_is_handed_no_descriptor_its_runner_was_started_with() {
    let root = directory();
    let probe = plant(
        root.path(),
        "inheriting",
        &[
            // Its parent is its stage, whose parent is the runner.
            "read -r _ _ _ runner _ < /proc/$PPID/stat; [ -e /proc/$runner/fd/7 ] && echo runner-holds; \
             [ -e /proc/$$/fd/7 ] || echo program-apart",
        ],
    );
    let results = root.path().join("results");
    std::fs::create_dir(&results).expect("results");
    let list = root.path().join("machine-bound.tsv");
    std::fs::write(&list, MACHINE_BOUND).expect("the list");
    let said: Said = Run::new("/bin/sh")
        .args(["-c", "exec \"$0\" \"$@\" 7</dev/null", PROGRAM])
        .args(arguments(
            "1",
            &root.path().join("history"),
            &results.join("times"),
            &results,
            &list,
        ))
        .stdin(lines(&[Step {
            deadline: 60,
            recorded: &probe,
            network: "machine",
        }]))
        .output()
        .expect("the run")
        .into();
    assert_eq!(said.code, Some(0), "{}", said.all());
    let log = std::fs::read_to_string(results.join("0.ran")).expect("said");
    assert!(log.contains("runner-holds\nprogram-apart\n"), "{log}");
}

/// The named pipe `path`, made by `mkfifo`, open for reading and writing
/// -- so that what is written to it stays while the run reads it -- with
/// `tokens` written.
fn jobserver(path: &Path, tokens: &[u8]) -> std::fs::File {
    let made: Said = Run::new("mkfifo")
        .args([path])
        .output()
        .expect("mkfifo")
        .into();
    assert_eq!(made.code, Some(0), "{}", made.all());
    let mut pipe = std::fs::File::options()
        .read(true)
        .write(true)
        .open(path)
        .expect("opened");
    pipe.write_all(tokens).expect("the tokens");
    pipe
}

/// What the named pipe `path` holds now, read without waiting.
fn held(path: &Path) -> Vec<u8> {
    use std::io::Read as _;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).expect("no NUL");
    let mut pipe = std::fs::File::from(
        atomos_syscall_process::file::openat2(
            atomos_syscall_process::file::At::WorkingDirectory,
            &path,
            atomos_syscall_process::file::OpenHow::READ_WITHOUT_WAITING,
        )
        .expect("opened"),
    );
    let mut held = Vec::new();
    let mut byte = [0_u8; 1];
    while let Ok(1) = pipe.read(&mut byte) {
        held.push(byte[0]);
    }
    held
}

/// Verifies: REQ-CI-665. Technique: scenario, a pair that differs in the
/// tokens alone. Oracle: specification -- of two programs each measured to
/// keep a core busy, the second starts only once the first has ended where
/// the jobserver hands the runner no token beside its own, whatever room
/// the machine has; with a token it may start beside it, as far as the
/// machine's load leaves room, which a test cannot hold still; and every
/// token taken is given back as the byte it was read as.
#[test]
fn programs_start_as_the_run_s_jobserver_hands_out_their_cores() {
    for (tokens, second) in [(&b""[..], Some("after")), (&b"+"[..], None)] {
        let root = directory();
        let first = root.path().join("first-runs");
        let seen = root.path().join("seen");
        let scripts = [
            format!(
                "touch {first}; sleep 2; rm {first}",
                first = first.display()
            ),
            format!(
                "sleep 0.5; if [ -e {first} ]; then echo beside; else echo after; fi > {seen}",
                first = first.display(),
                seen = seen.display()
            ),
        ];
        let history = root.path().join("timed");
        let mut kept = String::new();
        for (index, seconds) in [9.0, 1.0].iter().enumerate() {
            let key = kept_key(&[
                "-c".to_owned(),
                scripts[index].clone(),
                format!("pooled{index}"),
            ]);
            let _ = writeln!(kept, "1\tfeature\tplanted\t{seconds}\tok\t1.00\t{key}");
        }
        std::fs::write(&history, kept).expect("the history");
        let pooled = plant(
            root.path(),
            "pooled",
            &scripts.iter().map(String::as_str).collect::<Vec<_>>(),
        );
        let fifo = root.path().join("jobserver");
        let pipe = jobserver(&fifo, tokens);
        let results = root.path().join("results");
        std::fs::create_dir(&results).expect("results");
        let list = root.path().join("machine-bound.tsv");
        std::fs::write(&list, MACHINE_BOUND).expect("the list");
        let said: Said = Run::new(PROGRAM)
            .args(drawing_on(
                arguments("4", &history, &results.join("times"), &results, &list),
                "environment",
            ))
            .env_remove("CARGO_MAKEFLAGS")
            .env_remove("MFLAGS")
            .env(
                "MAKEFLAGS",
                format!("-j --jobserver-auth=fifo:{}", fifo.display()),
            )
            .stdin(lines(&[Step {
                deadline: 60,
                recorded: &pooled,
                network: "machine",
            }]))
            .timeout(Timeout::Start)
            .output()
            .expect("the run")
            .into();
        assert_eq!(said.code, Some(0), "{}", said.all());
        assert!(!said.all().contains("jobserver"), "{}", said.all());
        let seen = std::fs::read_to_string(&seen).expect("seen");
        if let Some(second) = second {
            assert_eq!(seen.trim(), second, "{tokens:?}");
        }
        assert_eq!(held(&fifo), tokens, "every token given back");
        drop(pipe);
    }
}

/// `words`, the words of `programs run`, with `jobserver` for its
/// jobserver.
fn drawing_on(mut words: Vec<String>, jobserver: &str) -> Vec<String> {
    let named = words
        .iter()
        .position(|word| word == "--jobserver")
        .expect("the runner's words name its jobserver");
    jobserver.clone_into(&mut words[named + 1]);
    words
}

/// Verifies: REQ-CI-665. Technique: error guessing -- the runner told to
/// draw on the run's jobserver where none is named, where the one named is
/// a pipe by its descriptors (a form the driver never makes) or no named
/// pipe, and told neither word. Oracle: specification -- each refused,
/// saying why, and no program started: never a silent admission by the
/// machine's load alone.
#[test]
fn a_runner_told_to_draw_on_a_jobserver_it_cannot_is_refused_saying_why() {
    let root = directory();
    let started = root.path().join("started");
    let probe = plant(
        root.path(),
        "refused",
        &[&format!("touch {}", started.display())],
    );
    let list = root.path().join("machine-bound.tsv");
    std::fs::write(&list, MACHINE_BOUND).expect("the list");
    // The first two fail the run; a word that is neither is no command
    // line the tree reads, refused at the usage status.
    for (variables, word, expected, code) in [
        (
            &[][..],
            "environment",
            "none of CARGO_MAKEFLAGS, MAKEFLAGS, MFLAGS names one",
            1,
        ),
        (
            &[("CARGO_MAKEFLAGS", "-j --jobserver-auth=7,7")][..],
            "environment",
            "is a pipe by its descriptors (7,7), not the run's",
            1,
        ),
        (
            &[("CARGO_MAKEFLAGS", "-j --jobserver-auth=fifo:/dev/null")][..],
            "environment",
            "the run's jobserver, /dev/null, is no named pipe",
            1,
        ),
        (
            &[][..],
            "inherited",
            "invalid argument 'inherited' for '--jobserver'",
            3,
        ),
    ] {
        let results = tempfile::tempdir_in(root.path()).expect("a directory of the run's");
        let words = drawing_on(
            arguments(
                "1",
                &root.path().join("history"),
                &results.path().join("times"),
                results.path(),
                &list,
            ),
            word,
        );
        let mut run = Run::new("/bin/sh")
            .args(["-c", "exec \"$0\" \"$@\" 7</dev/null", PROGRAM])
            .args(words)
            .env_remove("CARGO_MAKEFLAGS")
            .env_remove("MAKEFLAGS")
            .env_remove("MFLAGS");
        for (name, value) in variables {
            run = run.env(name, value);
        }
        let said: Said = run
            .stdin(lines(&[step(&probe)]))
            .output()
            .expect("the run")
            .into();
        assert_eq!(said.code, Some(code), "{word}: {}", said.all());
        assert!(said.all().contains(expected), "{}", said.all());
        assert!(!started.exists(), "no program started: {}", said.all());
    }
}

/// Verifies: REQ-CI-665, REQ-CI-6111. Technique: scenario. Oracle:
/// specification -- a program is handed none of the jobserver's variables
/// cargo recorded it with: the runner draws their tokens for it, and
/// withholds them; nor the driver's word that a job draws on the jobserver.
#[test]
fn no_program_is_handed_the_jobserver_s_variables() {
    let root = directory();
    // Recorded as cargo hands a program the run's variables.
    let mut handed = environment("unpooled0");
    for name in ["CARGO_MAKEFLAGS", "MAKEFLAGS", "MFLAGS"] {
        handed.insert(
            name.to_owned(),
            "-j --jobserver-auth=fifo:/run/jobserver".to_owned(),
        );
    }
    handed.insert("ATOMOS_CI_JOBSERVER".to_owned(), "environment".to_owned());
    let probe = root.path().join("unpooled.recorded");
    recorded::write(
        &probe,
        &[Recorded::new(
            "/bin/sh".to_owned(),
            owned(&[
                "-c",
                "echo \"[${CARGO_MAKEFLAGS-unset}][${MAKEFLAGS-unset}][${MFLAGS-unset}][${ATOMOS_CI_JOBSERVER-unset}][$PLANTED]\"",
                "unpooled0",
            ]),
            root.path().display().to_string(),
            handed,
        )],
    )
    .expect("recorded");
    let run = steps_ran(
        root.path(),
        "1",
        &root.path().join("history"),
        &[step(&probe)],
        "",
    );
    assert_eq!(run.said.code, Some(0), "{}", run.said.all());
    assert!(
        run.steps[0]
            .1
            .contains("[unset][unset][unset][unset][unpooled0]"),
        "{}",
        run.steps[0].1
    );
}

/// Verifies: REQ-CI-611. Technique: fault-injection. Oracle: specification.
/// A step's files that cannot be written -- a program's log, its output
/// once its programs ran -- fail the run, saying which.
#[test]
fn a_step_s_files_that_cannot_be_written_fail_the_run_saying_which() {
    let root = directory();
    let list = root.path().join("machine-bound.tsv");
    std::fs::write(&list, MACHINE_BOUND).expect("the list");
    let list = list.display().to_string();
    let forking = no_forking(root.path());
    let history = root.path().join("history").display().to_string();
    // A step's output that cannot be written, its programs having run.
    let blocked = tempfile::tempdir_in(root.path()).expect("results");
    std::fs::create_dir(blocked.path().join("0.ran")).expect("in the way");
    let in_the_way = blocked.path().display().to_string();
    let unsaid = driven(
        &run_words(
            "1",
            "1",
            "1800",
            [&history, &history, &in_the_way, &list, &forking],
        ),
        &format!(
            "0\t60\t{}\n",
            plant(root.path(), "said", &["true"]).display()
        ),
    );
    assert_eq!(unsaid.code, Some(1), "{}", unsaid.all());
    assert!(
        unsaid
            .errors
            .contains(&format!("{in_the_way}/0.ran could not be written")),
        "{}",
        unsaid.all()
    );
    // Results beneath a file: a program's log cannot be made.
    let quick = plant(root.path(), "quick", &["true"]);
    let beneath = root.path().join("a-file");
    std::fs::write(&beneath, "").expect("a file");
    let beneath = beneath.join("results").display().to_string();
    let unwritten = driven(
        &run_words(
            "1",
            "1",
            "1800",
            [&history, &history, &beneath, &list, &forking],
        ),
        &format!("0\t60\t{}\n", quick.display()),
    );
    assert_eq!(unwritten.code, Some(1), "{}", unwritten.all());
    assert!(
        unwritten
            .errors
            .contains(&format!("{beneath}/0.0.program could not be written")),
        "{}",
        unwritten.all()
    );
}

/// util-linux's neighbour `strace`, which makes the kernel refuse a system
/// call of a traced program (`-e inject`), as a failure of the machine
/// would.
const STRACE: &str = "/usr/bin/strace";

/// Linux's `PATH_MAX` (`linux/limits.h`): a path is at most one byte
/// shorter, its terminating nought counted.
const PATH_MAX: usize = 4096;

/// What `strace` shows of a call's string at most (its `-s`): the longest
/// line the driver writes in one call that a test finds its marker in, so
/// that none is cut -- the line that says a program is no file this user
/// may run, the program's path at its longest between the words around
/// it, in the network whose words are the longer
/// (`atomos_ci::programs::schedule`). The 256 bytes it was given cut that
/// line at 259 from a checkout of a long name under the coverage build
/// (2026-12-26).
fn shown() -> usize {
    use atomos_ci::programs::bound::Network;
    use atomos_ci::programs::network;

    let network = [Network::Own, Network::Machine]
        .map(|network| network::said(network).len())
        .into_iter()
        .max()
        .unwrap_or_default();
    "the program could not be started ".len()
        + network
        + ": ".len()
        + (PATH_MAX - 1)
        + " is no file this user may run".len()
}

/// Which of the calls that name a marker the kernel refuses.
#[derive(Debug, Clone, Copy)]
enum Which {
    /// The first.
    First,
    /// The last of a run that is not refused.
    Last,
}

/// The driver handed `input` and the words `arguments` gives for a
/// directory of the run's own, the kernel refusing with `errno` the call
/// `which` of its calls `calls` that name `marker`. Which call of its
/// name that is, is read from a traced run first: the standard library
/// makes calls of the same names before the driver's own.
fn refused(
    ([marker, calls, errno], which): ([&str; 3], Which),
    input: &[u8],
    arguments: impl Fn(&Path) -> Vec<String>,
) -> (Said, tempfile::TempDir) {
    let traced = directory();
    let trace = traced.path().join("trace");
    let words = |root: &Path, injected: Option<String>| -> Vec<String> {
        let mut words = owned(&["-qq", "-s", &shown().to_string(), "-o"]);
        words.push(trace.display().to_string());
        words.extend(["-e".to_owned(), format!("trace={calls}")]);
        words.extend(
            injected
                .into_iter()
                .flat_map(|inject| ["-e".to_owned(), inject]),
        );
        words.extend(["--".to_owned(), PROGRAM.to_owned()]);
        words.extend(arguments(root));
        words
    };
    let started = |words: Vec<String>| -> Said {
        Run::new(STRACE)
            .args(words)
            .stdin(input.to_vec())
            .timeout(Timeout::Start)
            .output()
            .expect("the driver traced")
            .into()
    };
    let _: Said = started(words(traced.path(), None));
    let lines = std::fs::read_to_string(&trace).expect("the trace");
    let named = |line: &&str| line.contains(marker);
    let at = match which {
        Which::First => lines.lines().position(|line| named(&line)),
        Which::Last => lines
            .lines()
            .enumerate()
            .filter(|(_, line)| named(line))
            .map(|(at, _)| at)
            .last(),
    }
    .unwrap_or_else(|| panic!("no call of {calls} names {marker}:\n{lines}"));
    let call = lines
        .lines()
        .nth(at)
        .and_then(|line| line.split_once('('))
        .map_or(calls, |(call, _)| call);
    let nth = lines
        .lines()
        .take(at + 1)
        .filter(|line| line.starts_with(&format!("{call}(")))
        .count();
    let root = directory();
    let said = started(words(
        root.path(),
        Some(format!("inject={call}:error={errno}:when={nth}")),
    ));
    (said, root)
}

/// Verifies: REQ-CI-612. Technique: fault-injection. Oracle: specification.
/// Each failure of the machine the runner tells apart before or as it
/// starts a program -- its signals, a waiting thread, its own program's
/// name, the descriptors it was started with, its input: the run ends with
/// status 1 saying which, and no step is said as run.
#[test]
fn each_failure_the_runner_cannot_run_past_ends_the_run_saying_which() {
    let root = directory();
    let passing = plant(root.path(), "passing", &["true"]);
    let input = format!("0\t60\t{}\n", passing.display());
    let list = root.path().join("machine-bound.tsv");
    std::fs::write(&list, MACHINE_BOUND).expect("the list");
    let words = |results: &Path| {
        arguments(
            "1",
            &results.join("history"),
            &results.join("times"),
            results,
            &list,
        )
    };
    let unrun = |run: &Said, results: &Path, said: &str, case: &str| {
        assert_eq!(run.code, Some(1), "{case}: {}", run.all());
        assert!(run.errors.contains(said), "{case}: {}", run.all());
        assert!(
            !results.join("0.done").exists(),
            "{case}: a step said as run"
        );
    };
    for (refusal, said) in [
        (
            (["SIGINT", "rt_sigaction", "EINVAL"], Which::First),
            "the run's signals could not be noted",
        ),
        // The waiting thread is the run's last.
        (
            (["CLONE_THREAD", "clone,clone3", "EAGAIN"], Which::Last),
            "no thread could be started to wait for a program's end",
        ),
        (
            (
                ["/proc/self/exe", "readlink,readlinkat", "ENOENT"],
                Which::First,
            ),
            "the driver's own program cannot be named",
        ),
        (
            (["close_range", "close_range", "EINVAL"], Which::First),
            "the descriptors the runner was started with could not be kept from its programs",
        ),
    ] {
        let (run, results) = refused(refusal, input.as_bytes(), words);
        unrun(&run, results.path(), said, &format!("{refusal:?}"));
    }
    // Input that is no text.
    let results = directory();
    let run: Said = Run::new(PROGRAM)
        .args(words(results.path()))
        .stdin(b"\xff\n".to_vec())
        .timeout(Timeout::Start)
        .output()
        .expect("the run")
        .into();
    unrun(
        &run,
        results.path(),
        "the steps could not be read",
        "no text",
    );
}

/// Verifies: REQ-CI-612. Technique: fault-injection. Oracle: specification.
/// The kernel refusing a write to a step's log -- its first line, and the
/// line that says why its program was not started: the run ends with
/// status 1 saying which.
#[test]
fn a_step_s_log_the_kernel_refuses_ends_the_run_saying_which() {
    let root = directory();
    let passing = plant(root.path(), "passing", &["true"]);
    let missing = root.path().join("missing.recorded");
    let program = Recorded::new(
        root.path().join("no-such-program").display().to_string(),
        Vec::new(),
        root.path().display().to_string(),
        environment("missing"),
    );
    recorded::write(&missing, std::slice::from_ref(&program)).expect("recorded");
    let list = root.path().join("machine-bound.tsv");
    std::fs::write(&list, MACHINE_BOUND).expect("the list");
    let words = |results: &Path| {
        arguments(
            "1",
            &results.join("history"),
            &results.join("times"),
            results,
            &list,
        )
    };
    for (refusal, recorded) in [
        (
            (["     Running ", "write", "ENOSPC"], Which::First),
            &passing,
        ),
        (
            (
                ["is no file this user may run", "write", "ENOSPC"],
                Which::First,
            ),
            &missing,
        ),
    ] {
        let input = format!("0\t60\t{}\tmachine\n", recorded.display());
        let (run, _results) = refused(refusal, input.as_bytes(), words);
        assert_eq!(run.code, Some(1), "{refusal:?}: {}", run.all());
        assert!(
            run.errors.contains("0.0.program could not be written"),
            "{refusal:?}: {}",
            run.all()
        );
    }
}

/// Verifies: REQ-CI-613. Technique: fault-injection. Oracle: specification.
/// The namespace's stage refused the bond to its runner: it starts
/// nothing, saying so with the shell's 126.
#[test]
fn a_stage_that_cannot_be_bound_to_its_runner_starts_nothing() {
    let (entered, _) = refused(
        (["PR_SET_PDEATHSIG", "prctl", "EINVAL"], Which::First),
        b"",
        |_| {
            owned(&[
                "__programs",
                "enter",
                "--runner",
                "1",
                "--network",
                "machine",
                "--",
                "/bin/true",
            ])
        },
    );
    assert_eq!(entered.code, Some(126), "{}", entered.all());
    assert!(
        entered
            .all()
            .contains("it could not be bound to its runner"),
        "{}",
        entered.all()
    );
}

/// The ways a planted program leaves a process running, each writing the
/// ID of what it left to the file `id`: a child it did not wait for, the
/// grandchild of a double fork, and a process that made a session of its
/// own (`setsid -f`), which tells its ID through the named pipe `pipe`.
fn leavings(id: &Path, pipe: &Path) -> [(&'static str, String); 3] {
    let (id, pipe) = (id.display(), pipe.display());
    [
        ("a child", format!("sleep 1200 & echo $! > {id}")),
        ("a double fork", format!("( sleep 1200 & echo $! > {id} )")),
        (
            "a session of its own",
            format!(
                "mkfifo {pipe}; setsid -f sh -c 'echo $$ > {pipe}; exec sleep 1200'; cat {pipe} > {id}"
            ),
        ),
    ]
}

/// The line the stage names a process a program left by, but its name.
const LEFT_LINE: &str = "the program left a process running as it ended, ended now: ";

/// Verifies: REQ-CI-672. Technique: partition. Oracle: specification.
/// A program that passes and leaves a process running, each way a process
/// outlives its parent, in a network of its own and on the machine's: its
/// step failed with the stage's 125, what it left named on its log by its
/// ID, and ended.
#[test]
fn a_program_that_leaves_a_process_running_fails_its_step_and_the_process_is_named_and_ended() {
    let root = directory();
    for network in ["own", "machine"] {
        for index in 0..3 {
            let id = root.path().join(format!("{network}-{index}.id"));
            let pipe = root.path().join(format!("{network}-{index}.pipe"));
            let (way, script) = leavings(&id, &pipe)[index].clone();
            let leaving = plant(
                root.path(),
                &format!("leaving-{network}-{index}"),
                &[&script],
            );
            let run = steps_ran(
                root.path(),
                "1",
                &root.path().join("history"),
                &[Step {
                    deadline: 60,
                    recorded: &leaving,
                    network,
                }],
                "",
            );
            let case = format!("{way} on the {network} network");
            assert_eq!(run.said.code, Some(0), "{case}: {}", run.said.all());
            let (done, log) = &run.steps[0];
            assert_eq!(done[0], "failed", "{case}: {log}");
            let left = written_id(&id);
            assert!(
                log.contains(LEFT_LINE) && log.contains(&format!(" ({left}")),
                "{case}: {log}"
            );
            assert!(
                log.ends_with("error: test failed: /bin/sh of its package ended with status 125\n"),
                "{case}: {log}"
            );
            assert!(ends(left), "{case}: what the program left still runs");
        }
    }
}

/// Verifies: REQ-CI-672. Technique: partition. Oracle: specification.
/// A program that killed its child and did not wait for it, and one whose
/// orphan -- a double fork's grandchild -- ended and was reaped while it
/// ran: nothing outlived either, and both pass.
#[test]
fn a_program_whose_processes_ended_with_it_or_before_passes() {
    let root = directory();
    for network in ["own", "machine"] {
        let pipe = root.path().join(format!("{network}.pipe"));
        let ended = plant(
            root.path(),
            &format!("ended-{network}"),
            &[
                "sleep 1200 & kill -KILL $!",
                // Spun until the stage has reaped the orphan, which nothing
                // says: its ID's directory goes as it is reaped.
                &format!(
                    "mkfifo {pipe}; ( sh -c 'echo $$ > {pipe}' & ); read orphan < {pipe}; \
                     while [ -e /proc/$orphan ]; do :; done",
                    pipe = pipe.display()
                ),
            ],
        );
        let run = steps_ran(
            root.path(),
            "2",
            &root.path().join("history"),
            &[Step {
                deadline: 60,
                recorded: &ended,
                network,
            }],
            "",
        );
        let (done, log) = &run.steps[0];
        assert_eq!(done[0], "ok", "on the {network} network: {log}");
        // Each program said its start, and nothing more.
        assert_eq!(
            log, "     Running /bin/sh\n     Running /bin/sh\n",
            "on the {network} network"
        );
    }
}

/// Verifies: REQ-CI-672. Technique: scenario. Oracle: specification.
/// What a left process started in turn, in a session of its own, which the
/// end of its parent hands to the stage only once the stage has ended that
/// parent: both named, both ended.
#[test]
fn what_a_left_process_started_is_found_as_it_is_handed_over_and_ended_too() {
    let root = directory();
    let [parent, child, pipe] =
        ["parent.id", "child.id", "child.pipe"].map(|name| root.path().join(name));
    let (parent_said, child_said, pipe) = (parent.display(), child.display(), pipe.display());
    let leaving = plant(
        root.path(),
        "handed",
        &[&format!(
            "mkfifo {pipe}; sh -c 'setsid sleep 1200 & echo $! > {pipe}; exec sleep 1200' & \
             echo $! > {parent_said}; cat {pipe} > {child_said}"
        )],
    );
    let run = steps_ran(
        root.path(),
        "1",
        &root.path().join("history"),
        &[step(&leaving)],
        "",
    );
    let (done, log) = &run.steps[0];
    assert_eq!(done[0], "failed", "{log}");
    let [parent, child] = [&parent, &child].map(|file| written_id(file));
    let named: Vec<&str> = log
        .lines()
        .filter(|line| line.starts_with(LEFT_LINE))
        .collect();
    assert_eq!(named.len(), 2, "{log}");
    assert!(named[0].contains(&format!(" ({parent}")), "{log}");
    assert!(named[1].contains(&format!(" ({child}")), "{log}");
    assert!(
        ends(parent) && ends(child),
        "what the program left still runs"
    );
}

/// The stage, `__programs enter`, handed `words` after its own, run by this
/// test, which is no runner of it (no `--runner`).
fn staged(words: &[&str]) -> Said {
    Run::new(PROGRAM)
        .args(["__programs", "enter", "--network", "machine", "--"])
        .args(words)
        .timeout(Timeout::Start)
        .output()
        .expect("the stage ran")
        .into()
}

/// Verifies: REQ-CI-672. Technique: scenario. Oracle: specification.
/// `SIGTERM` to the stage's group, as the runner asks a program's group to
/// end: the program hears it and ends as it chooses -- here once what it
/// started has ended, with 0 -- and the stage, which notes the signal,
/// outlives it and ends as its program did; a stage the signal ended would
/// take its program with it (the bond's parent-death signal).
#[test]
fn a_signal_to_the_stage_s_group_reaches_its_program_and_the_stage_ends_as_it_did() {
    use std::os::unix::process::CommandExt as _;

    let root = directory();
    let pipe = root.path().join("started");
    atomos_testkit::told::pipe(&pipe);
    // Asked to end while it waits: it says so, waits for its `sleep`, which
    // the group's signal ended, and passes. What it started says the
    // program is ready itself, once `SIGTERM` has its default disposition
    // there again: a signal that met the child between its fork and its
    // exec, while the shell's handler it inherited still caught it, was
    // lost at the exec, the `sleep` lived on and the second `wait` never
    // ended (18 of 50 runs under load, 2026-12-26).
    let script = format!(
        "trap 'echo asked' TERM; (trap - TERM; echo $$ > {}; exec sleep 600) & wait; wait; \
         echo ended",
        pipe.display()
    );
    let stage = atomos_testkit::run::command(PROGRAM)
        .args([
            "__programs",
            "enter",
            "--network",
            "machine",
            "--",
            "/bin/sh",
            "-c",
        ])
        .arg(&script)
        .process_group(0)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("started");
    let program = told(&pipe);
    let group = Pid::from_child(stage.id()).expect("an ID");
    kill_process_group(group, Signal::TERM).expect("signalled");
    assert!(atomos_testkit::run::ended(&stage, Timeout::Start).expect("waited"));
    let output = stage.wait_with_output().expect("reaped");
    assert_eq!(
        (
            output.status.code(),
            String::from_utf8_lossy(&output.stdout).as_ref()
        ),
        (Some(0), "asked\nended\n"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(ends(program), "the program outlived the stage");
}

/// Verifies: REQ-CI-672. Technique: decision-table. Oracle: specification.
/// The stage's status: the program's own where it left nothing, 128 and
/// the signal's number said where a signal ended it, the program's own
/// where it failed and left a process -- which is named all the same --,
/// and 125 where it passed and left one.
#[test]
fn the_stage_ends_as_its_program_did_but_where_it_passed_and_left_a_process() {
    let passed = staged(&["/bin/sh", "-c", "echo passed"]);
    assert_eq!((passed.code, passed.output.as_str()), (Some(0), "passed\n"));
    let failed = staged(&["/bin/sh", "-c", "exit 3"]);
    assert_eq!((failed.code, failed.output.as_str()), (Some(3), ""));
    let killed = staged(&["/bin/sh", "-c", "kill -KILL $$"]);
    assert_eq!(
        (killed.code, killed.output.as_str()),
        (Some(137), "the program was ended by SIGKILL\n")
    );
    for (script, code) in [
        ("sleep 1200 & echo $!", 125),
        ("sleep 1200 & echo $!; exit 3", 3),
    ] {
        let left = staged(&["/bin/sh", "-c", script]);
        assert_eq!(left.code, Some(code), "{script}: {}", left.all());
        let id: u32 = left
            .output
            .lines()
            .next()
            .and_then(|line| line.parse().ok())
            .expect("the ID of what it left");
        assert!(
            left.output.contains(LEFT_LINE) && left.output.contains(&format!(" ({id}")),
            "{script}: {}",
            left.all()
        );
        assert!(ends(id), "{script}: what the program left still runs");
    }
}

/// Verifies: REQ-CI-672. Technique: fault-injection. Oracle: specification.
/// Each call the stage makes before the program starts that the kernel
/// refuses -- the reaper, its signals, its own program's name, the start
/// of the bond's stage --: it starts nothing, saying why with the shell's
/// 126; and a wait it is refused, for the program's end or for what the
/// program left: said, the stage failing.
#[test]
fn each_call_the_stage_is_refused_is_said_and_fails_it() {
    let stage = |_: &Path| {
        owned(&[
            "__programs",
            "enter",
            "--network",
            "machine",
            "--",
            "/bin/sh",
            "-c",
            "echo ran",
        ])
    };
    for (refusal, said) in [
        (
            (["PR_SET_CHILD_SUBREAPER", "prctl", "EINVAL"], Which::First),
            "it could not be made the reaper of what the program leaves (PR_SET_CHILD_SUBREAPER)",
        ),
        (
            (["SIGINT", "rt_sigaction", "EINVAL"], Which::First),
            "its signals could not be noted",
        ),
        (
            (
                ["/proc/self/exe", "readlink,readlinkat", "ENOENT"],
                Which::First,
            ),
            "the driver's own program cannot be named",
        ),
        (
            (["clone", "clone,clone3", "EAGAIN"], Which::First),
            "__programs bond",
        ),
    ] {
        let (entered, _) = refused(refusal, b"", stage);
        assert_eq!(entered.code, Some(126), "{refusal:?}: {}", entered.all());
        assert!(
            entered
                .output
                .starts_with("the program could not be started on the machine's network: ")
                && entered.output.contains(said)
                && !entered.output.lines().any(|line| line == "ran"),
            "{refusal:?}: {}",
            entered.all()
        );
    }
    let (unwaited, _) = refused((["WNOWAIT", "waitid", "EINVAL"], Which::First), b"", stage);
    assert_eq!(unwaited.code, Some(1), "{}", unwaited.all());
    assert!(
        unwaited
            .output
            .contains("the stage could not wait for the program's end"),
        "{}",
        unwaited.all()
    );
    let (unreaped, _) = refused(
        (["WEXITED, NULL", "waitid", "EINVAL"], Which::First),
        b"",
        stage,
    );
    assert_eq!(unreaped.code, Some(125), "{}", unreaped.all());
    assert!(
        unreaped.output.starts_with("ran\n")
            && unreaped
                .output
                .contains("what the program left could not be waited for"),
        "{}",
        unreaped.all()
    );
}

/// Verifies: REQ-CI-612. Technique: partition. Oracle: specification.
/// The bond's stage, `__programs bond`, alone: bound to this test as its
/// stage it turns into the program; bound to a stage that is not its
/// parent, refused the bond by the kernel, or handed a program that is not
/// there, it starts nothing, saying why with the shell's 126; and words it
/// does not take are its misuse.
#[test]
fn the_bond_s_stage_turns_into_its_program_only_bound_to_its_parent() {
    let bond = |words: &[&str]| -> Said {
        Run::new(PROGRAM)
            .args(["__programs", "bond"])
            .args(words)
            .timeout(Timeout::Start)
            .output()
            .expect("the bond's stage ran")
            .into()
    };
    let parent = std::process::id().to_string();
    let turned = bond(&[&parent, "--", "/bin/echo", "turned"]);
    assert_eq!((turned.code, turned.output.as_str()), (Some(0), "turned\n"));
    let other = std::process::id().wrapping_add(1).to_string();
    for (words, said) in [
        (
            vec![other.as_str(), "--", "/bin/true"],
            "the program could not be started: its stage ended before it started\n",
        ),
        (
            vec![parent.as_str(), "--", "/no-such-program"],
            "the program could not be started: No such file or directory",
        ),
    ] {
        let unstarted = bond(&words);
        assert_eq!(unstarted.code, Some(126), "{words:?}: {}", unstarted.all());
        assert!(
            unstarted.output.starts_with(said),
            "{words:?}: {}",
            unstarted.all()
        );
    }
    // Words it does not take: refused by the tree, or by the bond where
    // the tree takes them -- no `--`, or nothing after it.
    for (words, said) in [
        (
            &["seven", "--", "/bin/true"][..],
            "invalid argument 'seven' for 'STAGE': not a decimal number",
        ),
        (&[parent.as_str()][..], "missing command operand"),
        (
            &[parent.as_str(), "-", "/bin/true"][..],
            "__programs bond: takes STAGE -- PROGRAM [ARGUMENT...]",
        ),
        (
            &[parent.as_str(), "--"][..],
            "__programs bond: takes STAGE -- PROGRAM [ARGUMENT...]",
        ),
    ] {
        let misused = bond(words);
        assert_eq!(misused.code, Some(3), "{words:?}: {}", misused.all());
        assert!(
            misused.errors.contains(said),
            "{words:?}: {}",
            misused.all()
        );
    }
    let (refused_bond, _) = refused(
        (["PR_SET_PDEATHSIG", "prctl", "EINVAL"], Which::First),
        b"",
        |_| owned(&["__programs", "bond", "1", "--", "/bin/true"]),
    );
    assert_eq!(refused_bond.code, Some(126), "{}", refused_bond.all());
    assert!(
        refused_bond
            .output
            .contains("it could not be bound to its stage"),
        "{}",
        refused_bond.all()
    );
}

/// The variable that makes the two tests below the fixture they drive: the
/// directory the holder's file is made in. Unset, each is a test of the
/// runner that runs this program, its own binary, with it set
/// ([`atomos_testkit::run::test_started`]'s way).
const FIXTURE: &str = "ATOMOS_FORKING_FIXTURE";

/// The fixture's test that holds a file open for writing, as a test does
/// that writes a program it then starts (§5d rule 36).
const HOLDER: &str = "a_file_is_held_open_for_writing_beside_a_test_that_starts_a_program";

/// The fixture's test that starts a program.
const STARTER: &str = "a_program_started_beside_a_held_file_holds_none_of_it";

/// `open(2)`'s flags as Linux numbers them (`<asm-generic/fcntl.h>`): for
/// writing, made where it is not there -- and without `O_CLOEXEC`, so that
/// a fork's copy outlives its program's exec, where `O_CLOEXEC` closes it
/// only then: the fork's whole life is the window, not its first moment.
const WRITE_ONLY: u32 = 0o1;
const CREATE: u32 = 0o100;

/// How the fixture's two tests meet in one process: the holder's file
/// opened.
static MEETING: (std::sync::Mutex<bool>, std::sync::Condvar) =
    (std::sync::Mutex::new(false), std::sync::Condvar::new());

/// The holder's file, held open for the rest of its process's life, as a
/// test's file is that another test of its process still writes.
static HELD: std::sync::OnceLock<std::os::fd::OwnedFd> = std::sync::OnceLock::new();

/// The fixture's step: this program, running the two tests side by side
/// (two threads), its directory `directory`, as the crate `atomos-xtask`'s
/// target `test/programs`.
fn holder_and_starter(directory: &Path) -> PathBuf {
    let mut environment = environment("fixture");
    environment.insert("CARGO_PKG_NAME".to_owned(), "atomos-xtask".to_owned());
    environment.insert(FIXTURE.to_owned(), directory.display().to_string());
    let program = Recorded::new(
        std::env::current_exe()
            .expect("this program")
            .display()
            .to_string(),
        owned(&["--exact", HOLDER, STARTER, "--test-threads", "2"]),
        directory.display().to_string(),
        environment,
    );
    let path = directory.join("fixture.recorded");
    recorded::write(&path, &[program]).expect("recorded");
    path
}

/// Verifies: REQ-CI-6131, REQ-CI-6132. Technique: scenario. Oracle:
/// specification. Escape: ESC-13. The class and its breakers. Run side by side outside the runner, as a
/// person's `cargo test` runs them, the program the fixture's starter
/// starts holds the file the holder writes. Run by the runner side by
/// side, the starter not listed, the testkit refuses to start it, naming
/// the test and the list. As the fixture, this test holds the file.
#[test]
fn a_file_is_held_open_for_writing_beside_a_test_that_starts_a_program() {
    if let Some(directory) = std::env::var_os(FIXTURE) {
        let path =
            std::ffi::CString::new(Path::new(&directory).join("held").as_os_str().as_bytes())
                .expect("a path");
        let held = atomos_syscall_process::file::openat(
            atomos_syscall_process::file::At::WorkingDirectory,
            &path,
            WRITE_ONLY | CREATE,
            0o600,
        )
        .expect("the held file");
        assert!(HELD.set(held).is_ok(), "the file held once");
        let (opened, meeting) = &MEETING;
        *opened.lock().expect("the meeting") = true;
        meeting.notify_all();
        return;
    }
    let root = directory();
    // Side by side, as cargo runs them: the class.
    let said: Said = Run::new(std::env::current_exe().expect("this program"))
        .args(["--exact", HOLDER, STARTER, "--test-threads", "2"])
        .env(FIXTURE, root.path())
        .env_remove(atomos_testkit::sharing::TEST_PROCESS)
        .timeout(Timeout::Start)
        .output()
        .expect("the fixture")
        .into();
    assert_eq!(said.code, Some(101), "{}", said.all());
    assert!(
        said.output.contains(&format!("test {STARTER} ... FAILED"))
            && said.output.contains(&format!("test {HOLDER} ... ok"))
            && said
                .all()
                .contains("its program holds the file another test writes"),
        "{}",
        said.all()
    );
    // By the runner, side by side, the starter not listed: refused.
    let run = steps_ran_within(
        root.path(),
        "1",
        "1800",
        &root.path().join("history"),
        &[step(&holder_and_starter(root.path()))],
        ["", ""],
    );
    let (done, log) = &run.steps[0];
    assert_eq!(done[0], "failed", "{log}");
    assert!(
        log.contains(&format!(
            "{STARTER} starts a program while the other tests of its program run beside it"
        )) && log.contains("name the test in ci/forking-tests.tsv")
            && log.contains(&format!("test {HOLDER} ... ok")),
        "{log}"
    );
}

/// Verifies: REQ-CI-6131. Technique: scenario. Oracle: specification.
/// Escape: ESC-13. The passer: the starter listed, the runner runs it alone, in a process
/// of its own, where it holds no file of the holder's, which runs beside
/// nothing that starts a program. As the fixture, this test starts the
/// program and reads what it holds.
#[test]
fn a_program_started_beside_a_held_file_holds_none_of_it() {
    if std::env::var_os(FIXTURE).is_some() {
        // Beside the holder, its file opened first; alone, nothing to wait
        // for.
        if std::env::var_os(atomos_testkit::sharing::TEST_PROCESS).as_deref()
            != Some(std::ffi::OsStr::new("alone"))
        {
            let (opened, meeting) = &MEETING;
            drop(
                meeting
                    .wait_while(opened.lock().expect("the meeting"), |opened| !*opened)
                    .expect("the meeting"),
            );
        }
        let listing = atomos_testkit::run::command("/bin/sh")
            .args(["-c", "ls -l /proc/self/fd/"])
            .output()
            .expect("the program");
        let listing = String::from_utf8_lossy(&listing.stdout).into_owned();
        assert!(
            !listing.contains("/held"),
            "its program holds the file another test writes: {listing}"
        );
        return;
    }
    let root = directory();
    let run = steps_ran_within(
        root.path(),
        "1",
        "1800",
        &root.path().join("history"),
        &[step(&holder_and_starter(root.path()))],
        [
            "",
            &format!("atomos-xtask\ttest/programs\t{STARTER}\t-\tsh\n"),
        ],
    );
    let (done, log) = &run.steps[0];
    assert_eq!(done[0], "ok", "{log}");
    // Two programs: the holder beside nothing, the starter alone.
    assert_eq!(log.matches("running 1 test").count(), 2, "{log}");
    assert!(
        log.contains(&format!("test {HOLDER} ... ok"))
            && log.contains(&format!("test {STARTER} ... ok")),
        "{log}"
    );
}

/// Verifies: REQ-CI-6131. Technique: fault-injection. Oracle: specification.
/// A program with a listed test whose tests cannot be listed is not
/// started: its step fails, saying why.
#[test]
fn a_program_that_cannot_list_its_tests_fails_its_step_saying_why() {
    let root = directory();
    let mut environment = environment("unlisted");
    environment.insert("CARGO_PKG_NAME".to_owned(), "atomos-xtask".to_owned());
    let path = root.path().join("unlisted.recorded");
    recorded::write(
        &path,
        &[Recorded::new(
            "/bin/sh".to_owned(),
            owned(&["-c", "echo no such option >&2; exit 3"]),
            root.path().display().to_string(),
            environment,
        )],
    )
    .expect("recorded");
    let run = steps_ran_within(
        root.path(),
        "1",
        "1800",
        &root.path().join("history"),
        &[step(&path)],
        ["", "atomos-xtask\tbin/sh\tany\t-\tsh\n"],
    );
    let (done, log) = &run.steps[0];
    assert_eq!(done[0], "failed", "{log}");
    assert!(
        log.contains(
            "could not list the tests its step asks for: its listing ended with status 3: \
             no such option"
        ),
        "{log}"
    );
}
