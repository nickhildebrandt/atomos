// SPDX-License-Identifier: Apache-2.0

//! `atomos-operations` as a program, on a bus of the test's own and a
//! state directory of the test's own, each job run by the program
//! started again as its confined helper: work handed over to it before, as a journal, with
//! its folders kept by the service manager, goes on by itself after its
//! crash once and waits for the person after the second (`SIGKILL` while
//! it copies, twice); `SIGTERM` -- systemd's stop at the session's end --
//! stops a running copy at its next step, records it as the session's end
//! and ends with success; it says why it cannot start, ends when its name
//! is another's, and says its version.
//!
//! The service manager is played as systemd plays it: the program is
//! started by a shell that lowers its soft limit of descriptors below
//! systemd's, sets `LISTEN_PID` to its own process, opens
//! the kept file proof and folders at 3, 4 and 5 -- newest first, as
//! systemd's store hands them back, each under its name; the proof the
//! test made as an app makes it, opened again through the test's own
//! `/proc/<pid>/fd` -- and becomes the program
//! (`sd_listen_fds(3)`). The program places its callers by the real
//! `/proc`, so its calls are answered or refused as the test's own unit
//! is placed; the tests of who it answers run the service in the test's
//! process, with a `/proc` of the test's own (`tests/service.rs`). Here no
//! call is made: the work is laid down as the service lays an app's
//! `Copy` down.

mod common;

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{BufRead as _, BufReader};
use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use atomos_confinement::channel::{Channel, Messages as _, pair};
use atomos_confinement::launch::{self, Helper, Program};
use atomos_journal::message::operations::{
    OPERATIONS_ENDED, OPERATIONS_STOPPED, OPERATIONS_STOPPING, OPERATIONS_WORK_FOUND,
};
use atomos_operations::copying::{BARRIER, Settings};
use atomos_operations::interface::NAME;
use atomos_operations::journal::{self, Boot, Cause, Owner, Record};
use atomos_operations::journal_store::Journals;
use atomos_operations::proof;
use atomos_operations::running::{self, Operation, Order, Report, Reports, Request};
use atomos_operations::work::Conflict;
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::fs::{Mode, OFlags};
use atomos_syscall::io::COUNTED;
use atomos_syscall::net::{RecvFlags, recvmsg};
use atomos_syscall::process::ChildStatus;
use atomos_syscall::time::Timespec;
use atomos_syscall_process::process::{Pid, Signal, kill_process};
use atomos_testkit::bus::{Bus, SESSION_BUS};
use atomos_testkit::processes;
use atomos_testkit::run::{self, Run};
use atomos_testkit::timeout::Timeout;
use atomos_testkit::watched;
use tempfile::TempDir;

use common::places::directory;

const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-operations");
const APP: &str = "de.ts13.atomos.Files";
const ID: &str = "0000000000000001";

/// How long the program and each of its lines are waited for.
const PATIENCE: Duration = Timeout::Answer.duration();

/// How large the source is: larger than any copy of it the test can wait
/// for between two of the program's lines, and sparse, so that it takes
/// no room of its own. It lies on another file system than the copy
/// (`/dev/shm`, a tmpfs), since a file system that shares extents copies
/// it at once, however large (XFS's reflinks, measured on the build VMs:
/// 4 GiB in under 30 ms); between two, every byte is read and written.
const LARGE: u64 = 8 << 30;

/// The program, and the lines it says.
struct Service {
    child: Child,
    said: mpsc::Receiver<String>,
}

impl Service {
    /// The program started as the service manager starts it after its
    /// crash, handed the folders `kept`.
    fn start(bus: &Bus, state: &Path, kept: &Kept) -> Self {
        // The test's environment, so a measured run's profile is written
        // where it is read; the variables the program reads, its own.
        let proof = format!("/proc/{}/fd/{}", std::process::id(), kept.proof.as_raw_fd());
        let mut child = run::command("sh")
            .arg("-c")
            .arg(
                "ulimit -Sn 256; LISTEN_PID=$$; export LISTEN_PID; \
                 exec \"$0\" 3<>\"$1\" 4<\"$2\" 5<\"$3\"",
            )
            .arg(PROGRAM)
            .arg(proof)
            .arg(kept.folder.path())
            .arg(&kept.destination)
            .env("LISTEN_FDS", "3")
            // Newest first, as systemd's store hands them back.
            .env("LISTEN_FDNAMES", format!("{ID}.2:{ID}.1:{ID}.0"))
            .env_remove("NOTIFY_SOCKET")
            .env(SESSION_BUS, bus.address())
            .env("XDG_STATE_HOME", state)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|error| panic!("the program: {}", atomos_error::said(&error)));
        let stderr = child.stderr.take().expect("its standard error");
        let (sender, said) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        Self { child, said }
    }

    fn line(&self) -> String {
        self.said
            .recv_timeout(PATIENCE)
            .expect("the program says a line")
    }

    fn pid(&self) -> Pid {
        Pid::from_raw(i32::try_from(self.child.id()).expect("a pid")).expect("a pid")
    }

    /// Its children: the helpers of its runs.
    fn helpers(&self) -> Vec<Pid> {
        let tasks = PathBuf::from(format!("/proc/{}/task", self.child.id()));
        fs::read_dir(tasks)
            .expect("its threads")
            .flat_map(|task| {
                fs::read_to_string(task.expect("a thread").path().join("children"))
                    .unwrap_or_default()
                    .split_whitespace()
                    .map(|pid| Pid::from_raw(pid.parse().expect("a pid")).expect("a pid"))
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// Kills it, as a crash does.
    fn kill(mut self) {
        kill_process(self.pid(), Signal::KILL).expect("SIGKILL sent");
        let status = self.child.wait().expect("its status");
        assert!(!status.success(), "{status:?}");
    }

    /// Sends it `SIGTERM`, as systemd stops it -- blocked and read by its
    /// loop before it says its first line: whether it ended with success,
    /// and its lines after.
    fn stop(mut self) -> (bool, Vec<String>) {
        kill_process(self.pid(), Signal::TERM).expect("SIGTERM sent");
        assert!(
            run::ended(&self.child, Timeout::Answer).expect("waited for"),
            "the program outlived SIGTERM"
        );
        let status = self.child.wait().expect("its status");
        let mut lines = Vec::new();
        while let Ok(line) = self.said.recv_timeout(PATIENCE) {
            lines.push(line);
        }
        (status.success(), lines)
    }
}

/// A program a failed test leaves is not left running.
impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The folders of the work the service manager keeps: the destination,
/// and the source's folder, which lives as long as the test.
struct Kept {
    destination: PathBuf,
    folder: TempDir,
    /// The file proof the app made in the destination ([`proof`]).
    proof: OwnedFd,
}

/// A copy of a large file laid down in `place`'s state as the service
/// lays an app's `Copy` down, in this boot: its journal, and its folders.
fn handed_over(place: &Path) -> (PathBuf, Kept) {
    let folder = tempfile::Builder::new()
        .tempdir_in("/dev/shm")
        .expect("a folder on another file system");
    let source = folder.path().join("large");
    fs::File::create(&source)
        .and_then(|file| file.set_len(LARGE))
        .expect("a sparse source");
    let destination = place.join("to");
    fs::create_dir_all(&destination).expect("a destination");
    let opened = OwnedFd::from(fs::File::open(&destination).expect("opened"));
    let proof = proof::made(opened.as_fd()).expect("the proofs").remove(0);
    let journals = Journals::new(place.join("state/atomos/operations"));
    let work = common::works::copy(&[source], destination.clone(), Conflict::Refuse);
    let begun = Record::Begun {
        boot: Boot::of(Path::new(Boot::KERNEL)).expect("this boot"),
        token: 1,
        owner: Owner::App(APP.to_owned()),
        work,
    };
    journals
        .begin(ID, &begun.framed().expect("a record"))
        .expect("begun");
    (
        journals.path(ID),
        Kept {
            destination,
            folder,
            proof,
        },
    )
}

/// What the journal at `path` records.
fn records(path: &Path) -> Vec<Record> {
    journal::read(&fs::read(path).expect("read"))
        .expect("a journal")
        .records
}

/// Waits until the journal at `path` records that the work went on, by
/// itself: its run has begun.
fn going_on(path: &Path) {
    // Looked at again each time a file of its folder is written.
    let folder = path.parent().expect("the journals' folder");
    let went_on = watched::until(folder, PATIENCE, || {
        records(path).iter().any(|record| {
            matches!(
                record,
                Record::Resumed {
                    automatic: true,
                    ..
                }
            )
        })
    });
    assert!(went_on, "the work does not go on");
}

/// Its soft and hard limit of descriptors, as `/proc` says them.
fn descriptors(pid: u32) -> (String, String) {
    let limits = fs::read_to_string(format!("/proc/{pid}/limits")).expect("its limits");
    let line = limits
        .lines()
        .find(|line| line.starts_with("Max open files"))
        .expect("the descriptors' line");
    let mut numbers = line["Max open files".len()..].split_whitespace();
    (
        numbers.next().expect("soft").to_owned(),
        numbers.next().expect("hard").to_owned(),
    )
}

/// Verifies: REQ-OPS-15, REQ-OPS-3, REQ-OPS-17. Technique: scenario (the
/// service killed while it copies, twice). Oracle: specification (the
/// owner's Q-629: after its own crash it goes on once by itself; its
/// helper killed with it; its soft limit of descriptors raised to the
/// hard one).
#[test]
fn killed_while_it_copies_it_goes_on_by_itself_once_and_then_waits_for_the_person() {
    let place = directory();
    let state = place.path().join("state");
    let (journal, kept) = handed_over(place.path());
    let bus = Bus::start("operations");
    let service = Service::start(&bus, &state, &kept);
    assert_eq!(
        service.line(),
        format!(
            "<6>[{}] {ID}: goes on by itself",
            OPERATIONS_WORK_FOUND.name
        )
    );
    let (soft, hard) = descriptors(service.child.id());
    assert_eq!(soft, hard);
    assert_ne!(soft, "256");
    going_on(&journal);
    let helpers = service.helpers();
    assert_eq!(helpers.len(), 1);
    service.kill();
    // Its helper is killed with it, and writes no more.
    for helper in helpers {
        gone(helper);
    }
    // Nothing ended it.
    let recorded = records(&journal);
    assert!(
        !recorded
            .iter()
            .any(|record| matches!(record, Record::Ended(_))),
        "{recorded:?}"
    );
    let service = Service::start(&bus, &state, &kept);
    assert_eq!(
        service.line(),
        format!(
            "<6>[{}] {ID}: waits for the person: stopped-twice",
            OPERATIONS_WORK_FOUND.name
        )
    );
    let (succeeded, lines) = service.stop();
    assert!(succeeded, "{lines:?}");
    assert_eq!(
        lines,
        [
            format!(
                "<5>[{}] stopping, as SIGTERM asked",
                OPERATIONS_STOPPING.name
            ),
            format!(
                "<6>[{}] stopped in order, as SIGTERM asked",
                OPERATIONS_STOPPED.name
            )
        ]
    );
    // Nothing of it under its final name.
    assert!(!place.path().join("to/large").exists());
}

/// Verifies: REQ-OPS-10, REQ-OPS-17. Technique: scenario (`SIGTERM` to
/// the service and its helper while it copies, as the service manager
/// ends a unit). Oracle: specification (the session's end recorded; the
/// person asked at the next start).
#[test]
fn sigterm_while_it_copies_stops_the_copy_in_order_and_the_next_start_asks_the_person() {
    let place = directory();
    let state = place.path().join("state");
    let (journal, kept) = handed_over(place.path());
    let bus = Bus::start("operations");
    let service = Service::start(&bus, &state, &kept);
    assert_eq!(
        service.line(),
        format!(
            "<6>[{}] {ID}: goes on by itself",
            OPERATIONS_WORK_FOUND.name
        )
    );
    going_on(&journal);
    // As the service manager ends a unit: `SIGTERM` to each of its
    // processes, the helper's first.
    let helpers = service.helpers();
    assert_eq!(helpers.len(), 1);
    for helper in helpers {
        kill_process(helper, Signal::TERM).expect("SIGTERM sent");
    }
    let (succeeded, lines) = service.stop();
    assert!(succeeded, "{lines:?}");
    assert_eq!(
        lines,
        [
            format!(
                "<5>[{}] stopping, as SIGTERM asked",
                OPERATIONS_STOPPING.name
            ),
            format!(
                "<6>[{}] stopped in order, as SIGTERM asked",
                OPERATIONS_STOPPED.name
            )
        ]
    );
    assert_eq!(
        records(&journal).last(),
        Some(&Record::Interrupted(Cause::SessionEnd))
    );
    let service = Service::start(&bus, &state, &kept);
    assert_eq!(
        service.line(),
        format!(
            "<6>[{}] {ID}: waits for the person: session-end",
            OPERATIONS_WORK_FOUND.name
        )
    );
    let (succeeded, _) = service.stop();
    assert!(succeeded);
    assert!(!place.path().join("to/large").exists());
}

/// A start the program refuses: its arguments, the variables set or
/// removed, and what it says.
type Case<'a> = (&'a [&'a str], &'a [(&'a str, Option<&'a str>)], String);

/// Verifies: REQ-OPS-17. Technique: error guessing (each thing it needs
/// missing). Oracle: specification (said, and a failure).
#[test]
fn the_program_says_why_it_cannot_serve() {
    let place = directory();
    let state = place.path().join("state");
    // No bus, below the kit's directory (§5d rule 31), whose path is short
    // wherever it lies: the error said of a path too long is another.
    let absent = atomos_testkit::shallow::directory("operations-bus")
        .expect("a directory of the test's own");
    let gone = format!("unix:path={}", absent.path().join("no-bus").display());
    let cases: [Case<'_>; 4] = [
        (&[APP], &[], "it takes no argument but --version".to_owned()),
        (
            &[],
            &[(SESSION_BUS, None), ("XDG_RUNTIME_DIR", None)],
            "neither DBUS_SESSION_BUS_ADDRESS nor XDG_RUNTIME_DIR names the session bus".to_owned(),
        ),
        (
            &[],
            &[
                (SESSION_BUS, Some(gone.as_str())),
                ("XDG_STATE_HOME", Some("relative")),
                ("HOME", None),
            ],
            "there is no place to keep the work".to_owned(),
        ),
        (
            &[],
            &[
                (SESSION_BUS, Some(gone.as_str())),
                ("XDG_STATE_HOME", Some(state.to_str().expect("a text"))),
            ],
            "<3>".to_owned(),
        ),
    ];
    for (arguments, environment, said) in cases {
        let mut program = Run::new(PROGRAM).args(arguments);
        for (key, value) in environment {
            program = match value {
                Some(value) => program.env(key, value),
                None => program.env_remove(key),
            };
        }
        let out = program
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(!out.status.success(), "{arguments:?}: {out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.starts_with("<3>") && stderr.contains(&said),
            "{arguments:?}: {stderr}"
        );
    }
}

/// Verifies: REQ-OPS-3, REQ-OPS-17. Technique: error guessing (more
/// descriptors named than were handed; descriptors named for another
/// process). Oracle: specification (refused, nothing taken; none taken).
#[test]
fn the_program_takes_only_the_descriptors_the_service_manager_handed_it() {
    let place = directory();
    // No bus, below the kit's directory (§5d rule 31), whose path is short
    // wherever it lies: the error said of a path too long is another.
    let absent = atomos_testkit::shallow::directory("operations-bus")
        .expect("a directory of the test's own");
    let gone = format!("unix:path={}", absent.path().join("no-bus").display());
    let more = Run::new("sh")
        .args([
            "-c".as_ref(),
            "LISTEN_PID=$$; export LISTEN_PID; exec \"$0\"".as_ref(),
            PROGRAM.as_ref(),
        ] as [&std::ffi::OsStr; 3])
        .env("LISTEN_FDS", "1000")
        .env(SESSION_BUS, &gone)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let stderr = String::from_utf8_lossy(&more.stderr);
    assert!(
        stderr.starts_with(&format!(
            "<3>[{}] the folders the service manager kept could not be taken: ",
            OPERATIONS_ENDED.name
        )),
        "{stderr}"
    );
    // Named for another process: none taken, and on to the bus.
    let other = Run::new(PROGRAM)
        .env("LISTEN_PID", "1")
        .env("LISTEN_FDS", "1000")
        .env(SESSION_BUS, &gone)
        .env("XDG_STATE_HOME", place.path())
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let stderr = String::from_utf8_lossy(&other.stderr);
    assert!(
        stderr.starts_with("<3>") && !stderr.contains("kept could not be taken"),
        "{stderr}"
    );
}

/// Verifies: REQ-OPS-5. Technique: error guessing (the program started as
/// a copy's helper, its channel closed before a request, handed a count
/// that is none, granted what is no grant, or named a service that is
/// not its parent). Oracle:
/// specification -- it ends at once, having done nothing: confined, by its
/// filter.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "the test starts the helper by the launcher itself with descriptors of its choosing, as the case it makes needs and the one start of a helper never does (decision 0350)"
)]
fn the_program_as_a_helper_handed_no_request_ends_at_once() {
    let place = directory();
    let journal = place.path().join("journal");
    fs::write(&journal, b"").expect("written");
    // Opened as the service opens a journal for its helper.
    let journal = fs::File::from(
        atomos_syscall::fs::open(
            &journal,
            OFlags::RDWR | OFlags::APPEND | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .expect("opened"),
    );
    let destination = fs::File::open(place.path()).expect("opened");
    let null = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")
        .expect("the null device");
    // Handed a count, and the folders it counts (`ATOMOS_HANDED`), it
    // confines itself, and its end is then a call off its list (decision
    // 0139); handed no count, folders its parent did not count or counted
    // otherwise, a grant that is none or holds a right the kernel does not
    // name, or a service that is not the process that started it -- one
    // that ended before it began --, it ends before, having taken nothing.
    let parent = std::process::id().to_string();
    let copying = running::DESTINATION.bits().to_string();
    let unknown = (1_u64 << 63).to_string();
    let (parent, copying, unknown) = (parent.as_str(), copying.as_str(), unknown.as_str());
    for (count, handed, service, granted, end) in [
        (
            "1",
            Some("1"),
            parent,
            copying,
            ChildStatus::Killed(Signal::SYS),
        ),
        ("none", Some("1"), parent, copying, ChildStatus::Exited(0)),
        ("1", None, parent, copying, ChildStatus::Exited(0)),
        ("1", Some("2"), parent, copying, ChildStatus::Exited(0)),
        ("2", Some("1"), parent, copying, ChildStatus::Exited(0)),
        ("1", Some("all"), parent, copying, ChildStatus::Exited(0)),
        ("1", Some("1"), "1", copying, ChildStatus::Exited(0)),
        ("1", Some("1"), parent, "none", ChildStatus::Exited(0)),
        ("1", Some("1"), parent, unknown, ChildStatus::Exited(0)),
    ] {
        let mut environment = launch::environment();
        environment.extend(handed.map(|handed| OsString::from(format!("{COUNTED}={handed}"))));
        let environment: Vec<&OsStr> = environment.iter().map(OsString::as_os_str).collect();
        let (channel, theirs) = pair().expect("a channel");
        // The one map of every helper: its journal, its channel, standard
        // error -- here the null device --, the destination.
        let descriptors = [
            (journal.as_fd(), 0),
            (theirs.as_fd(), 1),
            (null.as_fd(), 2),
            (destination.as_fd(), 3),
        ];
        let mut helper = Helper::start(&Program {
            path: Path::new(PROGRAM),
            arguments: &[
                OsStr::new("copy"),
                OsStr::new(count),
                OsStr::new(service),
                OsStr::new(granted),
            ],
            descriptors: &descriptors,
            // The environment a helper is given, so that a measured run
            // counts where it is read.
            environment: &environment,
        })
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        drop((theirs, channel));
        assert_eq!(
            helper.wait_within(PATIENCE).expect("waited for"),
            Some(end),
            "{count} {handed:?} {service} {granted}"
        );
    }
}

/// Waits until process `pid` has ended: gone, or a zombie its new parent
/// has not yet reaped.
fn gone(pid: Pid) {
    let pid = pid.as_raw_nonzero().get();
    // Its pidfd readable, as the kernel says the end.
    let ended = processes::ended_within(pid.cast_unsigned(), PATIENCE).expect("waited for");
    assert!(ended, "process {pid} outlived its end");
}

/// A copy's request, as the service hands it to a helper it starts.
fn request() -> Request {
    Request {
        operation: Operation::Copy,
        resumed: None,
        settings: Settings {
            streams: std::num::NonZeroUsize::MIN,
            barrier: Some(BARRIER),
        },
        boot: Boot::of(Path::new(Boot::KERNEL)).expect("this boot"),
    }
}

/// The next report a helper sends on `channel`: waited for as long as an
/// answer is.
fn report(channel: &Channel) -> Report {
    let mut ready = [PollFd::new(channel, PollFlags::IN)];
    let polled = poll(&mut ready, Some(&Timespec::from(PATIENCE)));
    assert_eq!(polled, Ok(1), "it says how far it is");
    let mut buffer = vec![0; Reports::LONGEST];
    let length = recvmsg(channel, &mut buffer, RecvFlags::DONTWAIT)
        .expect("it says how far it is")
        .length;
    assert_ne!(length, 0, "it closed its channel");
    Report::read(&buffer[..length]).expect("a report")
}

/// Verifies: REQ-OPS-5, REQ-OPS-15. Technique: scenario (the process that
/// started a helper ends while the helper copies, its channel held open by
/// another process). Oracle: specification -- the kernel kills the
/// helper as its service ends (`PR_SET_PDEATHSIG`).
#[test]
fn a_helper_is_killed_as_the_service_that_started_it_ends() {
    let place = directory();
    let (journal, kept) = handed_over(place.path());
    let (channel, theirs) = pair().expect("a channel");
    // A shell plays the service: it starts the helper, handed as the
    // service hands it -- its journal, open for reading and appending, its
    // channel, standard error on the null device, the destination and the
    // folder from 3 on --, and waits for a line before it ends. The
    // channel's other end stays the test's, so only the service's end
    // ends it.
    // Opened as the service opens a journal for its helper.
    let journal = fs::File::from(
        atomos_syscall::fs::open(
            &journal,
            OFlags::RDWR | OFlags::APPEND | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .expect("its journal"),
    );
    let mut service = run::command("sh")
        .arg("-c")
        .arg(
            "ATOMOS_HANDED=2 \"$0\" copy 2 $$ \"$3\" 0<&2 3<\"$1\" 4<\"$2\" 2>/dev/null & read line",
        )
        .arg(PROGRAM)
        .arg(&kept.destination)
        .arg(kept.folder.path())
        .arg(running::DESTINATION.bits().to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::from(theirs))
        .stderr(Stdio::from(journal))
        .spawn()
        .unwrap_or_else(|error| panic!("the shell: {}", atomos_error::said(&error)));
    // Confined before it reads a byte: once it reports, its filter is
    // laid, as the kernel says it.
    channel
        .send(&Order::Run(request()).bytes(), &[])
        .expect("the request");
    let _ = report(&channel);
    // The shell's one child.
    let shell = service.id();
    let helper = fs::read_to_string(format!("/proc/{shell}/task/{shell}/children"))
        .expect("the shell's children");
    let helper = helper.trim();
    let status = fs::read_to_string(format!("/proc/{helper}/status")).expect("its status");
    assert!(status.lines().any(|line| line == "Seccomp:\t2"), "{status}");
    drop(service.stdin.take());
    assert!(
        run::ended(&service, Timeout::Answer).expect("waited for"),
        "the shell outlived its line"
    );
    let _ = service.wait();
    gone(Pid::from_raw(helper.parse().expect("an ID")).expect("an ID"));
    drop(channel);
}

/// Verifies: REQ-OPS-5, REQ-OPS-8. Technique: scenario (the service's end
/// of the channel closed while its helper copies). Oracle: specification
/// -- the helper ends at once and records nothing more; nothing is
/// published.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "the test starts the helper by the launcher itself with descriptors of its choosing, as the case it makes needs and the one start of a helper never does (decision 0350)"
)]
fn a_helper_whose_channel_closes_while_it_copies_ends_at_once_and_records_nothing() {
    let place = directory();
    let (journal, kept) = handed_over(place.path());
    let journals = Journals::new(place.path().join("state/atomos/operations"));
    let opened = journals.opened(ID).expect("its journal");
    let destination = fs::File::open(&kept.destination).expect("opened");
    let folder = fs::File::open(kept.folder.path()).expect("opened");
    let (channel, theirs) = pair().expect("a channel");
    let null = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")
        .expect("the null device");
    // The one map of every helper: its journal, its channel, standard
    // error -- here the null device --, and the two folders counted from 3
    // on.
    let descriptors = [
        (opened.as_fd(), 0),
        (theirs.as_fd(), 1),
        (null.as_fd(), 2),
        (destination.as_fd(), 3),
        (folder.as_fd(), 4),
    ];
    let mut environment = launch::environment();
    environment.push(OsString::from(format!("{COUNTED}=2")));
    let environment: Vec<&OsStr> = environment.iter().map(OsString::as_os_str).collect();
    let service = std::process::id().to_string();
    let granted = running::DESTINATION.bits().to_string();
    let mut helper = Helper::start(&Program {
        path: Path::new(PROGRAM),
        arguments: &[
            OsStr::new("copy"),
            OsStr::new("2"),
            OsStr::new(&service),
            OsStr::new(&granted),
        ],
        descriptors: &descriptors,
        environment: &environment,
    })
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    drop(theirs);
    channel
        .send(&Order::Run(request()).bytes(), &[])
        .expect("the request");
    // Until it says it wrote.
    loop {
        match report(&channel) {
            Report::Progress(progress) if progress.done > 0 => break,
            Report::Progress(_) => {}
            Report::Ran(ran) => panic!("it ended first: {ran:?}"),
        }
    }
    drop(channel);
    assert_eq!(
        helper.wait_within(PATIENCE).expect("waited for"),
        Some(ChildStatus::Killed(Signal::SYS))
    );
    let recorded = records(&journal);
    assert!(
        !recorded
            .iter()
            .any(|record| matches!(record, Record::Ended(_) | Record::Interrupted(_))),
        "{recorded:?}"
    );
    assert!(!kept.destination.join("large").exists());
}

/// Verifies: REQ-OPS-17. Technique: error guessing. Oracle: specification.
#[test]
fn the_program_ends_where_its_name_is_another_s() {
    let place = directory();
    let bus = Bus::start("operations");
    let mut other = bus.connect();
    assert_eq!(other.request_name(NAME, 4, PATIENCE).expect("the name"), 1);
    let out = Run::new(PROGRAM)
        .env(SESSION_BUS, bus.address())
        .env("XDG_STATE_HOME", place.path())
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(!out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        format!(
            "<3>[{}] {NAME} has another owner on the session bus\n",
            OPERATIONS_ENDED.name
        )
    );
}

/// Verifies: REQ-OPS-17. Technique: example. Oracle: specification.
#[test]
fn the_program_says_its_version_and_the_commit_it_was_built_from() {
    let out = Run::new(PROGRAM)
        .args(["--version"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("{}\n", atomos_version::Identity::of("atomos-operations"))
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
}
