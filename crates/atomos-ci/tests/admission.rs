// SPDX-License-Identifier: Apache-2.0

//! A run of acceptance tests admitted by what their machines are given,
//! end to end: the driver's runner and broker (`atomos_ci::admission`) and
//! the reservation a machine takes before it starts
//! (`atomos_qemu::reservation`), each the real one, so that the two sides
//! of the one protocol are held to each other.
//!
//! The tests the runner starts are this program's own, by their names, as
//! the effect stage starts an acceptance test: each declares its machines
//! and reserves what a machine of its would be given at the broker its
//! environment names, says when it was granted (`<name>.held`), holds it
//! until the test that started the run releases it (`<name>.release`), and
//! says when it gave it back (`<name>.ended`). Run by themselves, with no
//! broker named, each holds that a machine's memory is then declared and
//! reserved nowhere, and the machine starts at once.

use std::io::Write as _;
use std::os::unix::process::ExitStatusExt as _;
use std::path::Path;
use std::sync::mpsc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use atomos_ci::admission::declarations::{self, Declared};
use atomos_ci::admission::need::Need;
use atomos_ci::admission::room::Host;
use atomos_ci::admission::{BROKER, OVERRAN, Run, Starts, Test, run};
use atomos_ci::machine::Kernel;
use atomos_ci::process::Program;
use atomos_qemu::reservation::{Beside, Error, Reservation};
use atomos_syscall_process::replacement::{Attributes, Existing, replace};
use atomos_testkit::timeout::Timeout;
use atomos_testkit::watched::made;

/// How long any one step of a run is waited for.
const PATIENCE: Duration = Timeout::Start.duration();

/// A group's `memory.events` where the kernel killed none of its processes.
const NOTHING_KILLED: &str = "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\noom_group_kill 0\n";

/// Nanoseconds since the epoch.
fn nanoseconds_now() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after the epoch")
        .as_nanos()
}

/// `text` written to `path` whole, by the one replacement of a file's
/// content, so that whoever waits for it reads all of it.
fn placed(path: &Path, text: &str) {
    replace(
        path,
        Attributes::masked(0o666),
        Existing::Replaced,
        |mut file| file.write_all(text.as_bytes()),
    )
    .expect("placed in the test's directory");
}

/// The test's machines declared at `mebibytes` at the broker its run names
/// (`atomos_qemu::reservation::Reservation::declared_by`), held until it
/// is dropped; nothing where no broker is named.
fn declared(mebibytes: u64) -> Reservation {
    Reservation::declared_by(mebibytes, |name| std::env::var_os(name)).expect("declared")
}

/// The memory of a machine of `mebibytes` reserved by the test `name` at
/// the broker its run names, its test's other reservations doing as
/// `beside` says -- once each of `after` is in the test's directory, and
/// the test declared that machine -- and held until `<name>.release` is.
/// Where no broker is named, nothing is declared or reserved, and the
/// machine would start at once.
fn a_machine_held(name: &str, (mebibytes, beside): (u64, Beside), after: &[&str]) {
    let Some(broker) = std::env::var_os(BROKER.0) else {
        let alone = Reservation::taken((mebibytes, beside), None, None).expect("nothing to ask");
        assert!(!alone.held(), "a machine run alone reserves nothing");
        assert!(!declared(mebibytes).held(), "and declares nothing");
        return;
    };
    let here = Path::new(".");
    for after in after {
        assert!(made(&here.join(after), PATIENCE), "{after} never came");
    }
    let declaration = declared(mebibytes);
    let account = std::env::var(BROKER.1).expect("the test's account");
    let reservation =
        Reservation::taken((mebibytes, beside), Some(Path::new(&broker)), Some(account))
            .expect("the memory granted");
    placed(
        &here.join(format!("{name}.held")),
        &nanoseconds_now().to_string(),
    );
    assert!(
        made(&here.join(format!("{name}.release")), PATIENCE),
        "never released"
    );
    placed(
        &here.join(format!("{name}.ended")),
        &nanoseconds_now().to_string(),
    );
    drop((reservation, declaration));
}

#[test]
fn a_machine_of_three_gibibytes() {
    // As a world of `atomos test`'s steps asks: its test's other
    // reservations end without it.
    a_machine_held("a_machine_of_three_gibibytes", (3072, Beside::Apart), &[]);
}

#[test]
fn another_machine_of_three_gibibytes() {
    a_machine_held(
        "another_machine_of_three_gibibytes",
        (3072, Beside::Held),
        &[],
    );
}

/// Machines declared at more than the run's room together -- two of 4096
/// MiB --: refused at once, saying the room, never waited for, before any
/// of them starts.
#[test]
fn a_machine_larger_than_the_room() {
    if std::env::var_os(BROKER.0).is_none() {
        return;
    }
    let refused =
        Reservation::declared_by(8192, |name| std::env::var_os(name)).expect_err("refused");
    assert!(
        matches!(&refused, Error::Refused { mebibytes: 8192, why }
            if why == "8192 MiB is more than the run's room of 4096 MiB on this host, which the run said as it started: it never fits there, and is not waited for"),
        "{refused:?}"
    );
}

/// A machine asked for before its test declared its machines, and one past
/// what it declared: each refused before it starts, saying why.
#[test]
fn machines_undeclared_and_past_their_declaration() {
    let Some(broker) = std::env::var_os(BROKER.0) else {
        return;
    };
    let account = std::env::var(BROKER.1).expect("the test's account");
    let asked = |mebibytes| {
        Reservation::taken(
            (mebibytes, Beside::Held),
            Some(Path::new(&broker)),
            Some(account.clone()),
        )
        .expect_err("refused")
    };
    let undeclared = asked(1024);
    assert!(
        matches!(&undeclared, Error::Refused { why, .. }
            if why.starts_with("1024 MiB asked before its test declared its machines")),
        "{undeclared:?}"
    );
    let declaration = declared(1024);
    let past = asked(1025);
    assert!(
        matches!(&past, Error::Refused { why, .. }
            if why == "1025 MiB would take its test's machines past the 1024 MiB it declared, 0 MiB of them held or asked for already"),
        "{past:?}"
    );
    drop(declaration);
}

/// A machine that holds the whole room and is never released: its test is
/// ended at its deadline, and its memory comes back with its end.
#[test]
fn a_machine_killed_while_it_holds_the_room() {
    a_machine_held(
        "a_machine_killed_while_it_holds_the_room",
        (4096, Beside::Held),
        &[],
    );
}

/// A machine that waits for the room the killed one held.
#[test]
fn a_machine_that_waits_for_the_killed_one() {
    a_machine_held(
        "a_machine_that_waits_for_the_killed_one",
        (4096, Beside::Held),
        &["a_machine_killed_while_it_holds_the_room.held"],
    );
}

#[test]
fn a_machine_that_fills_the_room() {
    a_machine_held("a_machine_that_fills_the_room", (4096, Beside::Held), &[]);
}

#[test]
fn a_machine_that_waits_for_the_room() {
    a_machine_held(
        "a_machine_that_waits_for_the_room",
        (4096, Beside::Held),
        &[
            "a_machine_that_fills_the_room.held",
            "a_test_that_outlives_its_deadline.held",
        ],
    );
}

/// Its machine held past its deadline: never released, it is ended there.
#[test]
fn a_test_that_outlives_its_deadline() {
    a_machine_held("a_test_that_outlives_its_deadline", (1, Beside::Held), &[]);
}

/// A test whose machine -- a process the kernel's view the run is given
/// names a QEMU -- outlives the test's deadline: it waits on it and, once
/// it ends, keeps its record (`<name>.record`) and fails, as a test whose
/// machine stopped does. Run by itself, with no broker named, it starts no
/// machine.
#[test]
fn a_test_whose_machine_outlives_its_deadline() {
    if std::env::var_os(BROKER.0).is_none() {
        return;
    }
    // A machine that never ends by itself: it reads its input, which the
    // test holds open, to its end.
    let mut machine = atomos_testkit::run::command("cat")
        .stdin(std::process::Stdio::piped())
        .spawn()
        .expect("its machine started");
    let input = machine.stdin.take();
    let (own, its) = (std::process::id().to_string(), machine.id().to_string());
    let processes = Path::new("processes");
    let task = processes.join(&own).join("task").join(&own);
    std::fs::create_dir_all(&task).expect("made");
    std::fs::create_dir_all(processes.join(&its)).expect("made");
    placed(&processes.join(&its).join("comm"), "qemu-system\n");
    placed(&task.join("children"), &format!("{its}\n"));
    let ended = machine.wait().expect("its machine waited on");
    placed(
        Path::new("a_test_whose_machine_outlives_its_deadline.record"),
        &format!("its machine ended by signal {:?}\n", ended.signal()),
    );
    drop(input);
    assert!(ended.success(), "its machine stopped answering");
}

/// A machine within the room that the host never has free: another run
/// holds it.
#[test]
fn a_machine_the_host_never_has_free() {
    a_machine_held(
        "a_machine_the_host_never_has_free",
        (4096, Beside::Held),
        &[],
    );
}

/// A test whose machine ends before the kernel kills in the run's group.
#[test]
fn a_test_ended_before_the_kill() {
    a_machine_held("a_test_ended_before_the_kill", (1, Beside::Held), &[]);
}

/// A test that runs on while the kernel kills in the run's group, and
/// passes.
#[test]
fn a_test_that_sees_the_kill() {
    a_machine_held("a_test_that_sees_the_kill", (2, Beside::Held), &[]);
}

/// A test that runs on while the kernel kills in the run's group, and
/// fails, as a test whose machine was killed does: run by itself, with no
/// broker named, it passes.
#[test]
fn a_test_killed_in_the_shared_window() {
    a_machine_held("a_test_killed_in_the_shared_window", (3, Beside::Held), &[]);
    assert!(
        std::env::var_os(BROKER.0).is_none(),
        "its machine stopped answering"
    );
}

/// Two machines of `mebibytes` each, declared together and started one by
/// one as a test of several machines starts them: the first reserved and
/// held, the second asked for once `other`, the test beside it, holds its
/// first too and the test that started the run says `seconds`, and both
/// held until the test ends. Where no broker is named, nothing is declared
/// or reserved.
fn two_machines_held(name: &str, other: &str, mebibytes: u64) {
    let Some(broker) = std::env::var_os(BROKER.0) else {
        return;
    };
    let here = Path::new(".");
    let declaration = declared(2 * mebibytes);
    let account = std::env::var(BROKER.1).expect("the test's account");
    let first = Reservation::taken(
        (mebibytes, Beside::Held),
        Some(Path::new(&broker)),
        Some(account.clone()),
    )
    .expect("the first machine granted");
    placed(
        &here.join(format!("{name}.first")),
        &nanoseconds_now().to_string(),
    );
    assert!(
        made(&here.join(format!("{other}.first")), PATIENCE),
        "{other} never held its first machine"
    );
    assert!(made(&here.join("seconds"), PATIENCE), "never let ask");
    let second = Reservation::taken(
        (mebibytes, Beside::Held),
        Some(Path::new(&broker)),
        Some(account),
    )
    .expect("the second machine granted");
    placed(
        &here.join(format!("{name}.both")),
        &nanoseconds_now().to_string(),
    );
    drop((first, second, declaration));
}

/// One of two tests whose machines, declared together, fill the run's room
/// between them; each holds its first before it asks for its second.
#[test]
fn one_of_a_pair_of_two_machines() {
    two_machines_held(
        "one_of_a_pair_of_two_machines",
        "the_other_of_a_pair_of_two_machines",
        1024,
    );
}

/// The other of the pair, admitted after the first.
#[test]
fn the_other_of_a_pair_of_two_machines() {
    two_machines_held(
        "the_other_of_a_pair_of_two_machines",
        "one_of_a_pair_of_two_machines",
        1024,
    );
}

/// A test that starts no machine, and declares none.
#[test]
fn no_machine_at_all() {}

/// Verifies: REQ-CI-641. Technique: partition (a test that declares, one
/// that asks for a machine before it declares, one that starts none, one
/// that asks for nothing within the bound). Oracle: specification: each
/// test's first request is read and refused, so that it starts nothing, and
/// one that asks for nothing declares nothing.
#[test]
fn what_each_test_declares_is_read_as_far_as_its_first_request() {
    let binary = std::env::current_exe().expect("this program");
    let log = tempfile::tempfile().expect("a log");
    let tests: Vec<String> = [
        "a_machine_of_three_gibibytes",
        "machines_undeclared_and_past_their_declaration",
        "no_machine_at_all",
        "a_machine_that_waits_for_the_room",
    ]
    .map(str::to_owned)
    .to_vec();
    let began = std::time::Instant::now();
    let read = declarations::read(
        &tests,
        |test| Program::new(&binary).args(["--exact", test, "--test-threads=1"]),
        &log,
        // A test that declares does so as it starts: within the time an
        // answer is given; the one that waits for the room is ended there.
        Timeout::Answer.duration(),
    )
    .expect("read");
    assert_eq!(
        read,
        [
            (tests[0].clone(), Declared::At(3072)),
            (tests[1].clone(), Declared::Undeclared(1024)),
            (tests[2].clone(), Declared::Nothing),
            (tests[3].clone(), Declared::Nothing),
        ]
    );
    assert!(
        began.elapsed() < PATIENCE,
        "the one that waits was ended at the bound"
    );
}

/// How a test of a run came out.
#[derive(Debug)]
struct Came {
    /// Its name.
    name: String,
    /// What its `.done` says: status, seconds, mebibytes, seconds waited,
    /// seconds of the processor; then `kernel-peak` and the kernel's most in
    /// mebibytes, or `-`.
    done: Vec<String>,
}

impl Came {
    /// Its `.done`'s field `index` read as seconds.
    fn seconds(&self, index: usize) -> f64 {
        self.done[index].parse().expect("seconds")
    }
}

/// A run of this program's tests `tests`, each with its deadline, on a
/// host of `room` mebibytes of which `free` are free, three at a time, each estimated at one mebibyte --
/// a history planted far too low -- in `directory`, started on a thread of
/// its own while `steer` releases its machines: how each came out, by
/// name, the most that ran at once, and what the run said in its status.
fn run_admitted(
    directory: &Path,
    room: (u64, u64),
    tests: &[(&str, Duration)],
    steer: impl FnOnce(),
) -> (Vec<Came>, usize) {
    let (came, most, _) = run_admitted_by(directory, room, tests, (Need::Measured(1), None), steer);
    (came, most)
}

/// [`run_admitted`], each test admitted by `need`, the run's group in
/// `slice` where one is named -- the run's own slice, which the caller lays
/// with its bound --: how each came out, by name, the most that ran at
/// once, and what the run said.
fn run_admitted_by(
    directory: &Path,
    (room, free): (u64, u64),
    tests: &[(&str, Duration)],
    (need, slice): (Need, Option<&str>),
    steer: impl FnOnce(),
) -> (Vec<Came>, usize, String) {
    let binary = std::env::current_exe().expect("this program");
    // A host of the room, the run in no bounded group.
    let kernel = Kernel {
        meminfo: directory.join("meminfo"),
        cgroup: directory.join("cgroup"),
        groups: directory.join("groups"),
        hostname: directory.join("hostname"),
        processes: directory.join("processes"),
        zoneinfo: directory.join("zoneinfo"),
        settings: directory.join("settings"),
    };
    // Beside the guests the build's working set alone: the kernel holds
    // nothing, keeps nothing free and lets no data wait.
    let total = (room + atomos_ci::admission::room::WORKING_SET) * 1024;
    std::fs::write(
        &kernel.meminfo,
        format!(
            "MemTotal: {total} kB\nMemFree: {total} kB\nMemAvailable: {} kB\nBuffers: 0 kB\n\
             Cached: 0 kB\nSwapCached: 0 kB\nAnonPages: 0 kB\n",
            free * 1024
        ),
    )
    .expect("written");
    std::fs::write(
        &kernel.zoneinfo,
        "Node 0, zone   Normal\n        high     0\n        managed  1\n        \
         protection: (0)\n",
    )
    .expect("written");
    std::fs::create_dir_all(&kernel.settings).expect("made");
    std::fs::write(kernel.settings.join("dirty_bytes"), "0\n").expect("written");
    std::fs::write(kernel.settings.join("dirty_ratio"), "0\n").expect("written");
    // The machine's root, which hands its groups the memory controller and
    // has no bound of its own, and the run's group in `slice`, unbounded, the
    // kernel having killed none of its processes; the slice laid by the
    // caller where it names one.
    let group = kernel.groups.join(slice.unwrap_or("")).join("run.scope");
    std::fs::write(
        &kernel.cgroup,
        format!(
            "0::/{}\n",
            group
                .strip_prefix(&kernel.groups)
                .expect("in the root")
                .display()
        ),
    )
    .expect("written");
    std::fs::create_dir_all(&group).expect("made");
    std::fs::write(
        kernel.groups.join("cgroup.controllers"),
        "cpu memory pids\n",
    )
    .expect("written");
    std::fs::write(group.join("cgroup.controllers"), "cpu memory pids\n").expect("written");
    std::fs::write(group.join("memory.max"), "max\n").expect("written");
    std::fs::write(group.join("memory.events"), NOTHING_KILLED).expect("written");
    let asked = Run {
        jobs: 3,
        host: Host::of(&kernel).expect("the run's group read"),
        scope: None,
        driver: binary.clone(),
        directory: directory.to_owned(),
        starts: Starts::Tests {
            binary,
            ignored: false,
        },
        results: directory.to_owned(),
        kept_free: None,
        sockets: None,
        placed: Vec::new(),
        told: atomos_ci::admission::Told::new(),
    };
    let tests: Vec<Test> = tests
        .iter()
        .map(|(name, deadline)| Test {
            name: (*name).to_owned(),
            deadline: *deadline,
        })
        .collect();
    let (sender, ended) = mpsc::channel();
    let running = std::thread::spawn(move || {
        // What the run says, kept: the test reads what it wrote.
        let (output, kept) = atomos_output::Output::kept(false);
        let _ = sender.send((run(&asked, tests, |_| need, &output), kept));
    });
    steer();
    let (ran, kept) = ended.recv_timeout(PATIENCE).expect("the run ended");
    let most = ran.expect("the run ran");
    running.join().expect("the run's thread");
    let mut came: Vec<Came> = std::fs::read_dir(directory)
        .expect("listed")
        .filter_map(|entry| {
            let path = entry.expect("an entry").path();
            let name = path
                .file_name()?
                .to_str()?
                .strip_suffix(".done")?
                .to_owned();
            let done = std::fs::read_to_string(&path).expect("read");
            Some(Came {
                name,
                done: done.split_whitespace().map(str::to_owned).collect(),
            })
        })
        .collect();
    came.sort_by(|first, second| first.name.cmp(&second.name));
    (came, most, kept.status())
}

/// When `test` was granted its memory and when it gave it back, in
/// nanoseconds since the epoch.
fn held_between(directory: &Path, test: &str) -> (u128, u128) {
    let read = |what: &str| -> u128 {
        std::fs::read_to_string(directory.join(format!("{test}.{what}")))
            .expect("written")
            .parse()
            .expect("a time")
    };
    (read("held"), read("ended"))
}

/// The machine granted its memory in `directory` and not yet released,
/// once there is one: released, and named in `released`.
fn release_the_next(directory: &Path, released: &mut Vec<String>) {
    let mut next = None;
    assert!(
        atomos_testkit::watched::until(directory, PATIENCE, || {
            next = std::fs::read_dir(directory)
                .expect("listed")
                .filter_map(|entry| {
                    let name = entry.ok()?.file_name().into_string().ok()?;
                    name.strip_suffix(".held").map(str::to_owned)
                })
                .find(|test| !released.contains(test));
            next.is_some()
        }),
        "no machine was granted its memory after {released:?}"
    );
    let next = next.expect("one held");
    std::fs::write(directory.join(format!("{next}.release")), "").expect("released");
    released.push(next);
}

/// Verifies: REQ-CI-641, REQ-CI-642. Technique: scenario (a history
/// planted too low, two machines that do not fit together, one larger
/// than the room). Oracle: specification: no machine is granted its
/// memory before the one that holds the room gave it back, the one larger
/// than the room is refused at once, saying the room, and each test's
/// history keeps what it reserved.
#[test]
fn machines_wait_for_room_a_history_too_low_overbooks_nothing_and_one_larger_is_refused() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let here = directory.path();
    let deadline = Timeout::Start.duration();
    let mut released = Vec::new();
    let (came, most, said) = run_admitted_by(
        here,
        (4096, 4096),
        &[
            ("a_machine_of_three_gibibytes", deadline),
            ("another_machine_of_three_gibibytes", deadline),
            ("a_machine_larger_than_the_room", deadline),
        ],
        (Need::Measured(1), None),
        || {
            for _ in 0..2 {
                release_the_next(here, &mut released);
            }
        },
    );
    assert_eq!(most, 3, "all three admitted by their history: {came:?}");
    assert!(
        said.contains(
            "a_machine_larger_than_the_room: its machines, declared at 8192 MiB, are refused \
             before any of them starts: 8192 MiB is more than the run's room of 4096 MiB on this \
             host"
        ),
        "the run names the test it refused: {said}"
    );
    let said: Vec<(&str, &str, &str)> = came
        .iter()
        .map(|came| {
            (
                came.name.as_str(),
                came.done[0].as_str(),
                came.done[2].as_str(),
            )
        })
        .collect();
    assert_eq!(
        said,
        [
            ("a_machine_larger_than_the_room", "0", "-"),
            ("a_machine_of_three_gibibytes", "0", "3072"),
            ("another_machine_of_three_gibibytes", "0", "3072"),
        ],
        "each kept at what it reserved, the refused one at nothing"
    );
    // Granted one after another, each once the one before gave its memory
    // back: the order they were released in.
    for pair in released.windows(2) {
        let (before, after) = (held_between(here, &pair[0]), held_between(here, &pair[1]));
        assert!(
            before.1 <= after.0,
            "{} was granted before {} gave its memory back: {came:?}",
            pair[1],
            pair[0]
        );
    }
}

/// Verifies: REQ-CI-642. Technique: boundary (a wait for room longer than
/// the deadline). Oracle: specification: a wait for room moves the
/// deadline and is no time of the test's own, and a test past its own is
/// ended, 124.
#[test]
fn a_wait_for_room_moves_the_deadline_and_a_test_past_its_own_is_ended() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let here = directory.path();
    let second = Duration::from_secs(1);
    // Room for one machine of 4096 MiB beside the other two tests' machine
    // of one mebibyte and planted estimate of one.
    let (came, _) = run_admitted(
        here,
        (4098, 4098),
        &[
            ("a_machine_that_fills_the_room", Timeout::Start.duration()),
            ("a_machine_that_waits_for_the_room", second),
            ("a_test_that_outlives_its_deadline", second),
        ],
        || {
            // The room is held until the run has ended a test at its
            // deadline: the one that waits for the room has waited past
            // its own by then.
            assert!(made(
                &here.join("a_test_that_outlives_its_deadline.done"),
                PATIENCE
            ));
            std::fs::write(here.join("a_machine_that_fills_the_room.release"), "")
                .expect("released");
            assert!(made(
                &here.join("a_machine_that_waits_for_the_room.held"),
                PATIENCE
            ));
            std::fs::write(here.join("a_machine_that_waits_for_the_room.release"), "")
                .expect("released");
        },
    );
    let status: Vec<(&str, &str)> = came
        .iter()
        .map(|came| (came.name.as_str(), came.done[0].as_str()))
        .collect();
    let overran = OVERRAN.to_string();
    assert_eq!(
        status,
        [
            ("a_machine_that_fills_the_room", "0"),
            ("a_machine_that_waits_for_the_room", "0"),
            ("a_test_that_outlives_its_deadline", overran.as_str()),
        ],
        "{came:?}"
    );
    let waiting = &came[1];
    assert!(
        waiting.seconds(3) > 1.0,
        "it waited past its deadline: {waiting:?}"
    );
    assert!(
        waiting.seconds(1) < waiting.seconds(3),
        "its own time: {waiting:?}"
    );
}

/// Verifies: REQ-CI-6214. Technique: fault-injection, scenario (a test
/// whose machine outlives its deadline, one that runs no machine, and one
/// that runs on). Oracle: specification: a test past its deadline is ended
/// by its scope, its machines first (`SIGTERM`), so that it fails as it
/// would and keeps its record, is written past its time, 124, and the run
/// goes on; one that runs no machine is ended at its deadline, and neither
/// waits for the grace a test with machines is given
/// ([`atomos_ci::admission::RECORDED_WITHIN`]).
#[test]
fn a_test_past_its_deadline_ends_by_its_machines_keeps_its_record_and_the_next_runs() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let here = directory.path();
    let second = Duration::from_secs(1);
    let began = std::time::Instant::now();
    let (came, _, said) = run_admitted_by(
        here,
        (4096, 4096),
        &[
            ("a_test_whose_machine_outlives_its_deadline", second),
            ("a_test_that_outlives_its_deadline", second),
            ("a_machine_of_three_gibibytes", Timeout::Start.duration()),
        ],
        (Need::Measured(1), None),
        || {
            // The one that runs on is released once both past their time
            // have ended.
            for ended in [
                "a_test_whose_machine_outlives_its_deadline.done",
                "a_test_that_outlives_its_deadline.done",
            ] {
                assert!(made(&here.join(ended), PATIENCE), "{ended}");
            }
            std::fs::write(here.join("a_machine_of_three_gibibytes.release"), "")
                .expect("released");
        },
    );
    let status: Vec<(&str, &str)> = came
        .iter()
        .map(|came| (came.name.as_str(), came.done[0].as_str()))
        .collect();
    let overran = OVERRAN.to_string();
    assert_eq!(
        status,
        [
            ("a_machine_of_three_gibibytes", "0"),
            ("a_test_that_outlives_its_deadline", overran.as_str()),
            (
                "a_test_whose_machine_outlives_its_deadline",
                overran.as_str()
            ),
        ],
        "{came:?}"
    );
    assert_eq!(
        std::fs::read_to_string(here.join("a_test_whose_machine_outlives_its_deadline.record"))
            .expect("its record kept"),
        "its machine ended by signal Some(15)\n",
        "its machine ended by SIGTERM, and the test kept its record before it ended"
    );
    assert!(
        began.elapsed() < atomos_ci::admission::RECORDED_WITHIN,
        "{:?}",
        began.elapsed()
    );
    // Said as notes, which the display wraps: read word by word.
    let said = said.split_whitespace().collect::<Vec<_>>().join(" ");
    // Each deadline is its second and what the test waited for room, which
    // the host's pace decides: the words around it are said exactly.
    let told = |test: &str, after: &str| {
        said.split(&format!("{test}: past its time: its deadline of "))
            .nth(1)
            .and_then(|rest| rest.split_once(" passed"))
            .is_some_and(|(_, rest)| rest.starts_with(after))
    };
    assert!(
        told(
            "a_test_whose_machine_outlives_its_deadline",
            "; its 1 machine process(es) ended first, so that it keeps its record with their \
             consoles, and it is ended 2 min 00 s later if it has not ended by then"
        ) && told(
            "a_test_that_outlives_its_deadline",
            ", and it runs no machine: it is ended now"
        ),
        "{said}"
    );
}

/// Verifies: REQ-CI-641. Technique: state transition (a test killed while
/// its machine holds the whole room). Oracle: specification: a reservation
/// is given back when its holder ends however it ends, and the machine
/// that waited for it is granted only then.
#[test]
fn the_memory_of_a_killed_test_s_machine_is_given_back_and_only_then_granted_again() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let here = directory.path();
    let began = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after the epoch");
    let (came, _) = run_admitted(
        here,
        // Room for one machine of 4096 MiB beside the other test's planted
        // estimate of one.
        (4097, 4097),
        &[
            (
                "a_machine_killed_while_it_holds_the_room",
                Duration::from_secs(1),
            ),
            ("a_machine_that_waits_for_the_killed_one", PATIENCE),
        ],
        || {
            assert!(made(
                &here.join("a_machine_that_waits_for_the_killed_one.held"),
                PATIENCE
            ));
            std::fs::write(
                here.join("a_machine_that_waits_for_the_killed_one.release"),
                "",
            )
            .expect("released");
        },
    );
    let status: Vec<(&str, &str)> = came
        .iter()
        .map(|came| (came.name.as_str(), came.done[0].as_str()))
        .collect();
    let overran = OVERRAN.to_string();
    assert_eq!(
        status,
        [
            ("a_machine_killed_while_it_holds_the_room", overran.as_str()),
            ("a_machine_that_waits_for_the_killed_one", "0"),
        ],
        "{came:?}"
    );
    assert!(
        !here
            .join("a_machine_killed_while_it_holds_the_room.ended")
            .exists(),
        "the killed one never gave its memory back itself"
    );
    // The killed test held the room until it was killed at its deadline,
    // a second after the run began at the earliest; the other machine was
    // granted only after that.
    let killed = (began + Duration::from_secs(1)).as_nanos();
    let (granted, _) = held_between(here, "a_machine_that_waits_for_the_killed_one");
    assert!(
        killed <= granted,
        "granted before the killed one's deadline: {came:?}"
    );
}

/// Verifies: REQ-CI-642. Technique: boundary (a machine within the room
/// that the host never has free, every test of the run waiting for it).
/// Oracle: specification: a wait only for what other runs hold counts
/// against the deadline, and the test is ended at it, 124, rather than
/// waiting without end.
#[test]
fn a_wait_only_for_what_other_runs_hold_counts_against_the_deadline() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let here = directory.path();
    // A host of 8 GiB, another run holding all but one of them.
    let (came, _) = run_admitted(
        here,
        (8192, 1024),
        &[("a_machine_the_host_never_has_free", Duration::from_secs(1))],
        || {},
    );
    let overran = OVERRAN.to_string();
    assert_eq!(came.len(), 1, "{came:?}");
    assert_eq!(came[0].done[0], overran, "{came:?}");
    assert!(
        !here.join("a_machine_the_host_never_has_free.held").exists(),
        "never granted"
    );
    assert!(came[0].seconds(3) > 0.0, "its wait said: {came:?}");
}

/// Verifies: REQ-CI-641, REQ-CI-642. Technique: scenario (a run in no
/// groups of its own; the kernel kills in the run's own group while two of
/// its tests run, after a third ended). Oracle: specification: each test
/// that ran while the run's own group's count of kills grew keeps no peak
/// as its need, and the one that failed has the words "no verdict" beside
/// its red; the one that ended before keeps what it reserved.
#[test]
fn a_kill_in_a_window_two_tests_share_keeps_neither_s_peak() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let here = directory.path();
    let deadline = Timeout::Start.duration();
    let (came, _) = run_admitted(
        here,
        (4096, 4096),
        &[
            ("a_test_ended_before_the_kill", deadline),
            ("a_test_that_sees_the_kill", deadline),
            ("a_test_killed_in_the_shared_window", deadline),
        ],
        || {
            for test in [
                "a_test_ended_before_the_kill",
                "a_test_that_sees_the_kill",
                "a_test_killed_in_the_shared_window",
            ] {
                assert!(made(&here.join(format!("{test}.held")), PATIENCE));
            }
            std::fs::write(here.join("a_test_ended_before_the_kill.release"), "")
                .expect("released");
            assert!(made(
                &here.join("a_test_ended_before_the_kill.done"),
                PATIENCE
            ));
            // The kernel kills a process of the run's group.
            placed(
                &here.join("groups/run.scope/memory.events"),
                "low 0\nhigh 0\nmax 0\noom 1\noom_kill 1\noom_group_kill 0\n",
            );
            for test in [
                "a_test_that_sees_the_kill",
                "a_test_killed_in_the_shared_window",
            ] {
                std::fs::write(here.join(format!("{test}.release")), "").expect("released");
            }
        },
    );
    let said: Vec<(&str, &str, &str)> = came
        .iter()
        .map(|came| {
            (
                came.name.as_str(),
                came.done[0].as_str(),
                came.done[2].as_str(),
            )
        })
        .collect();
    assert_eq!(
        said,
        [
            ("a_test_ended_before_the_kill", "0", "1"),
            ("a_test_killed_in_the_shared_window", "101", "-"),
            ("a_test_that_sees_the_kill", "0", "-"),
        ],
        "{came:?}"
    );
    // The last line a test's log says: the runner's after the test's own.
    let last = |test: &str| {
        std::fs::read_to_string(here.join(format!("{test}.log")))
            .expect("said")
            .lines()
            .rfind(|line| !line.is_empty())
            .map(str::to_owned)
    };
    let window = "the kernel killed 1 of the processes in the run's own group for want of \
                  memory within the host's memory while this test ran (oom_kill of its \
                  memory.events, 0 as it started and 1 as it ended): a machine of the test's \
                  that ended without a word may have been killed so, rather than hang; the most \
                  it held is not kept as its need";
    assert_eq!(
        last("a_test_killed_in_the_shared_window"),
        Some(format!(
            "no verdict: its machine was killed for memory -- {window}"
        ))
    );
    assert_eq!(last("a_test_that_sees_the_kill"), Some(window.to_owned()));
    assert!(
        last("a_test_ended_before_the_kill")
            .is_some_and(|line| line.starts_with("test result: ok. 1 passed")),
        "its own result is the last it says: {:?}",
        last("a_test_ended_before_the_kill")
    );
}

/// Verifies: REQ-CI-641. Technique: partition (a machine before its
/// test's declaration; one past it). Oracle: specification: each is
/// refused before it starts, and the run names the test.
#[test]
fn machines_undeclared_or_past_their_test_s_declaration_are_refused_before_they_start() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let here = directory.path();
    let test = "machines_undeclared_and_past_their_declaration";
    let (came, _, said) = run_admitted_by(
        here,
        (4096, 4096),
        &[(test, Timeout::Start.duration())],
        (Need::Declared, None),
        || {},
    );
    assert_eq!(came.len(), 1, "{came:?}");
    assert_eq!(came[0].done[0], "0", "{came:?}");
    for refused in [
        format!(
            "{test}: a machine of it, needing 1024 MiB, is refused before it starts: 1024 MiB \
             asked before its test declared its machines"
        ),
        format!(
            "{test}: a machine of it, needing 1025 MiB, is refused before it starts: 1025 MiB \
             would take its test's machines past the 1024 MiB it declared"
        ),
    ] {
        assert!(said.contains(&refused), "{said}");
    }
}

/// Verifies: REQ-CI-490, REQ-CI-641. Technique: scenario (two tests never
/// measured, each declaring two machines and holding its first, when the
/// run's own group is filled by what is not theirs -- a build's memory --
/// so that neither second fits). Oracle: specification: the run, stuck,
/// ends the test admitted last, which has no verdict: said so and counted,
/// its first words kept, it starts once more and passes; the other passes
/// as it was.
#[test]
fn a_test_the_run_had_to_stop_has_no_verdict_and_starts_once_more() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let here = directory.path();
    // The run's own slice bound at its room, holding nothing yet.
    let group = here.join("groups/gate.slice");
    std::fs::create_dir_all(&group).expect("made");
    std::fs::write(group.join("cgroup.controllers"), "cpu memory pids\n").expect("written");
    std::fs::write(group.join("memory.max"), format!("{}\n", 4096_u64 << 20)).expect("written");
    let holding = |mebibytes: u64| {
        placed(
            &group.join("memory.current"),
            &format!("{}\n", mebibytes << 20),
        );
        placed(
            &group.join("memory.stat"),
            "anon 0\nfile 0\nkernel 0\nshmem 0\ninactive_file 0\nactive_file 0\n\
             slab_reclaimable 0\n",
        );
    };
    holding(0);
    let deadline = Timeout::Start.duration();
    let stopped = "the_other_of_a_pair_of_two_machines";
    let (came, most, said) = run_admitted_by(
        here,
        (4096, 4096),
        &[
            ("one_of_a_pair_of_two_machines", deadline),
            (stopped, deadline),
        ],
        (Need::Declared, Some("gate.slice")),
        || {
            for test in ["one_of_a_pair_of_two_machines", stopped] {
                assert!(made(&here.join(format!("{test}.first")), PATIENCE));
            }
            // What is not theirs fills the run's group: neither second
            // fits, and nothing of the run's will free it.
            holding(4096);
            std::fs::write(here.join("seconds"), "").expect("let ask");
            // Its log is written to as the run says it stopped it.
            let log = here.join(format!("{stopped}.log"));
            assert!(
                atomos_testkit::watched::until(here, PATIENCE, || std::fs::read_to_string(&log)
                    .is_ok_and(|said| said.contains("no verdict"))),
                "the run never stopped it"
            );
            holding(0);
        },
    );
    assert_eq!(most, 2, "both admitted at once, by nothing: {came:?}");
    let ended: Vec<(&str, &str, &str)> = came
        .iter()
        .map(|came| {
            (
                came.name.as_str(),
                came.done[0].as_str(),
                came.done[2].as_str(),
            )
        })
        .collect();
    assert_eq!(
        ended,
        [
            ("one_of_a_pair_of_two_machines", "0", "2048"),
            (stopped, "0", "2048"),
        ],
        "both passed, each kept at both its machines: {said}"
    );
    let words = "no verdict: the run stopped it for room -- every running test waited for memory \
                 only the run's own would free, and the run ended this one, admitted last of \
                 those that held a reservation or a declaration; it was admitted by what it \
                 declares of its machines, never measured here, and held or reserved 2048 MiB at \
                 once by then; it starts once more, admitted by that";
    assert!(said.contains(&format!("{stopped}: {words}")), "{said}");
    assert!(
        said.contains("1 run(s) of tests had no verdict: the run stopped them for room"),
        "counted: {said}"
    );
    // What it said the first time stands before what it said again, the
    // run's words between them.
    let log = std::fs::read_to_string(here.join(format!("{stopped}.log"))).expect("said");
    let (first, again) = log.split_once(words).expect("the run's words in its log");
    assert!(!first.contains("test result"), "ended by the run: {log}");
    assert!(again.contains("test result: ok. 1 passed"), "{log}");
}
