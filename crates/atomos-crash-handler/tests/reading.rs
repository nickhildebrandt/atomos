// SPDX-License-Identifier: Apache-2.0

//! The reading helper's list of system calls, the trace of its reference
//! work; that a confined helper is not dumpable, so that its crash starts
//! no handler; and what comes of a helper that is refused its confinement,
//! ends before it answers, answers what does not read or passes the
//! deadline (decision 0139; crashsecrets2, coretech-r35).
//!
//! The helper of these tests is the handler's own program where it is the
//! one tested, and otherwise this binary itself, started as the probe: its
//! `main` takes the helper's descriptors and lays the layers it is told
//! before anything else, which a libtest harness, starting its threads
//! first, could not.
//!
//! The list is `data/system-calls`, compiled into the handler:
//! `ATOMOS_BLESS=1` writes it again from the trace of the reference work,
//! and a call the work starts to make that the list does not hold fails
//! [`the_list_is_the_trace_of_the_work`] until it is.

mod common;

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, RawFd};
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use atomos_confinement::launch::{self, Helper, Program};
use atomos_confinement::layers::{self, Confinement};
use atomos_confinement::system_calls::AllowList;
use atomos_confinement::trace;
use atomos_crash_handler::exchange::{self, Kept, LONGEST};
use atomos_crash_handler::process::Described;
use atomos_crash_handler::program::DEADLINE;
use atomos_crash_handler::reading::{
    self, CHANNEL, LIMITS, MODULE_FILE, PROGRAM_FILE, Reader, SYSTEM_CALLS,
};
use atomos_syscall::process::ChildStatus;
use atomos_syscall::seccomp::SystemCall;
use atomos_syscall_process::process::Signal;
use atomos_test_harness::{Failed, Threads, Trial};
use atomos_testkit::golden::Judged;
use atomos_testkit::timeout::Timeout;

use common::{Laid, START, holds, own_build_id, relinquished};

/// The first argument that makes this binary the probe.
const PROBE: &str = "probe";

/// The list's file, which a blessed run writes.
const LIST_FILE: &str = "data/system-calls";

/// The deadline of a run whose helper never answers: a second, which a
/// probe that never answers passes.
const LATE: Duration = Duration::from_secs(1);

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    if arguments.get(1).map(String::as_str) == Some(PROBE) {
        probe(arguments.get(2).map_or("", String::as_str));
    }
    let tests = vec![
        Trial::test(
            "the_list_is_the_trace_of_the_work",
            the_list_is_the_trace_of_the_work,
        ),
        Trial::test(
            "a_confined_helper_is_not_dumpable_so_its_crash_starts_no_handler",
            a_confined_helper_is_not_dumpable_so_its_crash_starts_no_handler,
        ),
        Trial::test(
            "a_helper_refused_its_confinement_costs_the_details_alone",
            a_helper_refused_its_confinement_costs_the_details_alone,
        ),
        Trial::test(
            "a_helper_that_ends_before_it_answers_costs_the_details_alone",
            a_helper_that_ends_before_it_answers_costs_the_details_alone,
        ),
        Trial::test(
            "a_helper_whose_answer_does_not_read_costs_the_details_alone",
            a_helper_whose_answer_does_not_read_costs_the_details_alone,
        ),
        Trial::test(
            "a_helper_past_the_deadline_costs_the_details_alone",
            a_helper_past_the_deadline_costs_the_details_alone,
        ),
        Trial::test(
            "a_helper_whose_answer_is_longer_than_a_frame_costs_the_details_alone",
            a_helper_whose_answer_is_longer_than_a_frame_costs_the_details_alone,
        ),
        Trial::test(
            "the_process_that_parses_holds_no_right_and_a_breaker_that_parses_unconfined_fails",
            the_process_that_parses_holds_no_right_and_a_breaker_that_parses_unconfined_fails,
        ),
    ];
    atomos_test_harness::main(Threads::Asked, |_| tests)
}

// ---------------------------------------------------------------------------
// The probe: a helper, in this binary.
// ---------------------------------------------------------------------------

/// The probe's work, `what`:
///
/// - `traced`: the helper's descriptors taken, its limits and a list of
///   every call laid, and the helper's work done;
/// - `dumpable`: the same layers, and whether it may be dumped said on its
///   channel;
/// - `refused`: a second thread started, and the helper's own confinement
///   laid, which refuses it;
/// - `ends`: the helper's own confinement laid, and its exit before it
///   answers;
/// - `garbage`: the helper's own confinement laid, the frame read, and an
///   answer that does not read written;
/// - `long`: the helper's own confinement laid, the frame read, and an
///   answer longer than a frame may be announced;
/// - `unconfined`: the breaker -- the helper's work done with no layer
///   laid;
/// - `late`: its limits laid -- its end at the end of the thread that
///   started it among them -- and its channel read for as long as it is
///   open, which the handler, waiting for an answer, holds: it never
///   answers.
fn probe(what: &str) -> ! {
    match what {
        "traced" => {
            let mut given = reading::given();
            traced_confinement();
            reading::work(&mut given);
        }
        "dumpable" => {
            let mut given = reading::given();
            traced_confinement();
            let said = match atomos_syscall::process::dumpable() {
                Ok(dumpable) => format!("dumpable {dumpable}\n"),
                Err(error) => format!("unknown {}\n", atomos_error::said(&error)),
            };
            if let Some(channel) = given.channel.as_mut() {
                let _ = channel.write_all(said.as_bytes());
                let _ = channel.read(&mut [0; 1]);
            }
        }
        "refused" => {
            let _second = std::thread::spawn(|| {
                loop {
                    std::thread::park();
                }
            });
            reading::confine();
        }
        "ends" => {
            let _given = reading::given();
            reading::confine();
        }
        "garbage" => {
            let mut given = reading::given();
            reading::confine();
            if let Some(channel) = given.channel.as_mut() {
                let _ = exchange::frame(channel);
                let _ = channel.write_all(&[1, 0, 0, 0, 9]);
                let _ = channel.read(&mut [0; 1]);
            }
        }
        "long" => {
            let mut given = reading::given();
            reading::confine();
            if let Some(channel) = given.channel.as_mut() {
                let _ = exchange::frame(channel);
                let _ = channel.write_all(&u32::MAX.to_le_bytes());
                let _ = channel.read(&mut [0; 1]);
            }
        }
        "unconfined" => {
            let mut given = reading::given();
            reading::work(&mut given);
        }
        "late" => {
            let mut given = reading::given();
            let _ = layers::limit_resources(&LIMITS);
            if let Some(channel) = given.channel.as_mut() {
                while matches!(channel.read(&mut [0; 64]), Ok(1..)) {}
            }
        }
        _ => {}
    }
    std::process::exit(0);
}

/// The helper's limits, and a list of every call, for the trace.
fn traced_confinement() {
    layers::confine(&Confinement {
        limits: LIMITS,
        system_calls: &AllowList::traced_run(),
        beneath: &[],
    });
}

// ---------------------------------------------------------------------------
// The test's side.
// ---------------------------------------------------------------------------

/// This binary, as the probe's program.
fn this_binary() -> PathBuf {
    std::env::current_exe()
        .unwrap_or_else(|error| panic!("this test's binary: {}", atomos_error::said(&error)))
}

/// The probe doing `what`, as the handler starts its reader.
fn probe_reader(what: &str) -> Reader {
    Reader {
        path: this_binary(),
        arguments: vec![OsString::from(PROBE), OsString::from(what)],
    }
}

/// A helper started at `path` with `arguments`, its channel the test's
/// and the two files where given, as the handler hands them.
fn started(
    path: &Path,
    arguments: &[&str],
    theirs: &UnixStream,
    files: Option<&std::fs::File>,
) -> Result<Helper, Failed> {
    let environment = launch::environment();
    let environment: Vec<&OsStr> = environment.iter().map(OsString::as_os_str).collect();
    let arguments: Vec<&OsStr> = arguments.iter().map(OsStr::new).collect();
    let mut descriptors: Vec<(BorrowedFd<'_>, RawFd)> = vec![(theirs.as_fd(), CHANNEL)];
    if let Some(file) = files {
        descriptors.push((file.as_fd(), PROGRAM_FILE));
        descriptors.push((file.as_fd(), MODULE_FILE));
    }
    Helper::start(&Program {
        path,
        arguments: &arguments,
        descriptors: &descriptors,
        environment: &environment,
    })
    .map_err(|error| atomos_error::said(&error).into())
}

/// The reference work: each crash the helper is handed, with the files or
/// without, and what it answers. A frame it refuses ends its work, and its
/// last line and its exit are calls off its list, as for every helper
/// (decision 0139): its filter ends it there.
fn reference() -> Vec<(&'static str, Vec<u8>, bool, Option<Described>)> {
    let line = format!(
        "{START:x}-{:x} r-xp 00000000 fd:01 7 /usr/lib/x86_64-linux-gnu/libz.so.1",
        START + 0x1000
    );
    let whole = Kept {
        instruction: START + 0x40,
        user: 1000,
        program: b"/usr/bin/editor".to_vec(),
        mapping: line.into_bytes(),
        group: b"0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-x.service\n"
            .to_vec(),
    };
    let build_id = own_build_id();
    let longest = Kept {
        instruction: 0x20,
        user: 1000,
        program: std::iter::once(b'/')
            .chain(std::iter::repeat_n(b'a', LONGEST - 1))
            .collect(),
        mapping: vec![b'b'; LONGEST],
        group: vec![b'c'; LONGEST],
    };
    vec![
        (
            "a crash in a library, with its files",
            whole.framed(),
            true,
            Some(Described {
                program: Some("editor".to_owned()),
                build_id: Some(build_id.clone()),
                unit: Some("user@1000.service".to_owned()),
                user_unit: Some("app-x.service".to_owned()),
                module: Some("libz.so.1".to_owned()),
                module_build_id: Some(build_id),
                address: Some(0x40),
            }),
        ),
        (
            "a crash in no file, without files",
            Kept {
                instruction: 0x10,
                ..Kept::default()
            }
            .framed(),
            false,
            Some(Described {
                address: Some(0x10),
                ..Described::default()
            }),
        ),
        (
            "the longest frame, without files",
            longest.framed(),
            false,
            Some(Described {
                program: Some("a".repeat(LONGEST - 1)),
                address: Some(0x20),
                ..Described::default()
            }),
        ),
    ]
}

/// The calls the probe made once confined, doing the work on `frame` with
/// the files where `files`; what it answered.
fn traced_work(
    frame: &[u8],
    files: Option<&std::fs::File>,
) -> Result<(Vec<SystemCall>, Option<Described>), Failed> {
    let (mut channel, theirs) = UnixStream::pair().expect("a channel");
    let environment = launch::environment();
    let environment: Vec<&OsStr> = environment.iter().map(OsString::as_os_str).collect();
    let arguments = [OsStr::new(PROBE), OsStr::new("traced")];
    let mut descriptors: Vec<(BorrowedFd<'_>, RawFd)> = vec![(theirs.as_fd(), CHANNEL)];
    if let Some(file) = files {
        descriptors.push((file.as_fd(), PROGRAM_FILE));
        descriptors.push((file.as_fd(), MODULE_FILE));
    }
    let binary = this_binary();
    let mut traced = trace::traced(&Program {
        path: &binary,
        arguments: &arguments,
        descriptors: &descriptors,
        environment: &environment,
    })
    .map_err(|error| atomos_error::said(&error))?;
    drop(theirs);
    channel.write_all(frame).expect("the frame");
    let answer = exchange::frame(&mut channel)
        .ok()
        .and_then(|body| exchange::answered(&body).ok());
    let _ = traced.helper().end();
    let trace = traced
        .finish(Timeout::Answer.duration())
        .map_err(|error| atomos_error::said(&error))?;
    let after = trace
        .after_confinement()
        .map_err(|error| atomos_error::said(&error))?;
    if after.is_empty() || trace.numbers().len() <= after.len() {
        return Err(format!("no confinement in the trace: {:?}", trace.numbers()).into());
    }
    Ok((after, answer))
}

fn the_list_is_the_trace_of_the_work() -> Result<(), Failed> {
    let program = std::fs::File::open(this_binary()).expect("this binary");
    let mut made = BTreeSet::new();
    for (what, frame, files, expected) in reference() {
        let (after, answered) = traced_work(&frame, files.then_some(&program))?;
        if answered != expected {
            return Err(format!("{what}: answered {answered:?}, not {expected:?}").into());
        }
        made.extend(after);
    }
    let made: Vec<SystemCall> = made.into_iter().collect();
    let list = AllowList::read(SYSTEM_CALLS).map_err(|error| atomos_error::said(&error))?;
    atomos_testkit::golden::held_by(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(LIST_FILE),
        list.regenerated(&made).to_string(),
        |golden| {
            let golden = AllowList::read(std::str::from_utf8(golden).ok()?).ok()?;
            let comparison = golden.compared(&made);
            Some(if comparison.agrees() {
                Judged::Alike("the same calls, written otherwise".to_owned())
            } else {
                Judged::Differs(format!(
                    "the reading helper's work made calls its list does not hold: {:?}; and \
                     the list holds calls it no longer made: {:?}",
                    comparison
                        .new
                        .iter()
                        .map(|call| call.word())
                        .collect::<Vec<_>>(),
                    comparison
                        .unused
                        .iter()
                        .map(|call| call.word())
                        .collect::<Vec<_>>(),
                ))
            })
        },
    );
    Ok(())
}

fn a_confined_helper_is_not_dumpable_so_its_crash_starts_no_handler() -> Result<(), Failed> {
    // Requirement (crashsecrets2, coretech-r35, the coordinator's condition
    // 3): a crash of the reading helper starts no second handler -- the
    // kernel hands no process that may not be dumped to one. Technique: the
    // helper's layers asked from within; the handler's own helper, once it
    // answered, seen from without; the helper made to crash by its own
    // filter. Oracle: PR_GET_DUMPABLE; the owner of the files under its
    // /proc/<pid>, which for a process that may not be dumped is its user
    // namespace's root's, never its own user's (proc(5)) -- seen as root or
    // as the overflow user, by where the test runs; and how it ended: by
    // SIGSYS, no core dumped.
    let (mut channel, theirs) = UnixStream::pair().expect("a channel");
    let mut helper = started(&this_binary(), &[PROBE, "dumpable"], &theirs, None)?;
    drop(theirs);
    let mut said = [0_u8; 15];
    let read = channel.read_exact(&mut said);
    let _ = helper.end();
    read.map_err(|error| format!("the probe said nothing: {}", atomos_error::said(&error)))?;
    if said != *b"dumpable false\n" {
        return Err(format!("the probe said {:?}", String::from_utf8_lossy(&said)).into());
    }

    let (mut channel, theirs) = UnixStream::pair().expect("a channel");
    let mut helper = started(
        Path::new(env!("CARGO_BIN_EXE_atomos-crash-handler")),
        &[reading::ARGUMENT],
        &theirs,
        None,
    )?;
    drop(theirs);
    channel
        .write_all(
            &Kept {
                instruction: 0x10,
                ..Kept::default()
            }
            .framed(),
        )
        .expect("the frame");
    let answered = exchange::frame(&mut channel);
    let information =
        std::fs::read_to_string(format!("/proc/self/fdinfo/{}", helper.pidfd().as_raw_fd()))
            .expect("the pidfd's information");
    let pid = atomos_peer::fdinfo::read(&information).expect("the helper's ID");
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    // Its effective user, the status's `Uid:` line's second field.
    let user = status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|ids| ids.split_whitespace().nth(1))
        .and_then(|id| id.parse::<u32>().ok());
    let owner = std::fs::metadata(format!("/proc/{pid}/status"))
        .ok()
        .map(|status| status.uid());
    let _ = helper.end();
    answered
        .map_err(|error| format!("the helper did not answer: {}", atomos_error::said(&error)))?;
    if user.is_none() || owner.is_none() || owner == user {
        return Err(format!(
            "the helper's /proc/<pid>/status is {owner:?}'s, its own user's ({user:?}): it may \
             be dumped"
        )
        .into());
    }

    // The handler's own helper made to crash: started with nothing handed,
    // it confines itself, says it has no channel, and its exit is a call
    // off its list -- SIGSYS, whose action is a core.
    let environment = launch::environment();
    let environment: Vec<&OsStr> = environment.iter().map(OsString::as_os_str).collect();
    let mut helper = Helper::start(&Program {
        path: Path::new(env!("CARGO_BIN_EXE_atomos-crash-handler")),
        arguments: &[OsStr::new(reading::ARGUMENT)],
        descriptors: &[],
        environment: &environment,
    })
    .map_err(|error| atomos_error::said(&error))?;
    let ended = helper.wait_within(Timeout::Answer.duration());
    let _ = helper.end();
    if !matches!(ended, Ok(Some(ChildStatus::Killed(Signal::SYS)))) {
        return Err(format!("the helper made to crash ended {ended:?}").into());
    }
    Ok(())
}

/// The handler run on a crash laid whole, its reading helper the probe
/// doing `what` within `deadline`: what journald was sent, which says the
/// crash by the kernel's words -- the process, its user and the signal --
/// and nothing parsed.
fn said_with_probe(what: &str, deadline: Duration) -> Result<String, Failed> {
    let laid = Laid::new();
    laid.crashed();
    let (status, said) = laid.run_reading(
        &laid.words(laid.child.id(), laid.handed()),
        relinquished,
        &probe_reader(what),
        deadline,
    );
    if status != 0 {
        return Err(format!("the run ended with {status}: {said}").into());
    }
    holds(
        &said,
        &[
            "MESSAGE_ID=e8f49f592c9c4cb4be4ecc0560ac0900\n",
            &format!("COREDUMP_PID={}\n", laid.child.id()),
            "COREDUMP_UID=1000\n",
            "COREDUMP_SIGNAL_NAME=SIGSEGV\n",
        ],
    );
    for never in [
        "ATOMOS_PROGRAM",
        "ATOMOS_BUILD_ID",
        "COREDUMP_UNIT",
        "MODULE",
    ] {
        if said.contains(never) {
            return Err(format!("{never} in\n{said}").into());
        }
    }
    Ok(said)
}

fn a_helper_refused_its_confinement_costs_the_details_alone() -> Result<(), Failed> {
    // Requirement (crashsecrets2, the coordinator's condition 2): a helper
    // refused its confinement reads nothing, and the crash is still said.
    let said = said_with_probe("refused", DEADLINE)?;
    holds(
        &said,
        &["ATOMOS_UNREAD=the reading helper could not confine itself, and read nothing\n"],
    );
    Ok(())
}

fn a_helper_that_ends_before_it_answers_costs_the_details_alone() -> Result<(), Failed> {
    let said = said_with_probe("ends", DEADLINE)?;
    holds(
        &said,
        &[
            "ATOMOS_UNREAD=the reading helper ended before it answered: its filter ended it at a \
           system call off its list (SIGSYS)\n",
        ],
    );
    Ok(())
}

fn a_helper_whose_answer_does_not_read_costs_the_details_alone() -> Result<(), Failed> {
    let said = said_with_probe("garbage", DEADLINE)?;
    holds(
        &said,
        &[
            "ATOMOS_UNREAD=the reading helper's answer does not read: a field is marked 9, \
           neither missing nor there\n",
        ],
    );
    Ok(())
}

fn a_helper_past_the_deadline_costs_the_details_alone() -> Result<(), Failed> {
    let said = said_with_probe("late", LATE)?;
    holds(
        &said,
        &["ATOMOS_UNREAD=the process was not read within 1 s, and is said without it\n"],
    );
    Ok(())
}

fn a_helper_whose_answer_is_longer_than_a_frame_costs_the_details_alone() -> Result<(), Failed> {
    let said = said_with_probe("long", DEADLINE)?;
    holds(
        &said,
        &[&format!(
            "ATOMOS_UNREAD=the reading helper's answer does not read: a length of {} bytes is \
             beyond its bound\n",
            u32::MAX
        )],
    );
    Ok(())
}

/// Why the process `pid`, which answered and waits to be ended, held a
/// right while it parsed, as its `/proc/<pid>/status` says it: a
/// capability in any set, no `no_new_privs`, or no seccomp filter -- whose
/// list ([`SYSTEM_CALLS`]) holds no call that opens a file, so that it has
/// no file access of its own.
fn rights_held(pid: u32) -> Option<String> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status"))
        .unwrap_or_else(|error| format!("unread: {}", atomos_error::said(&error)));
    let field = |name: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .map_or("missing", str::trim)
            .to_owned()
    };
    let none = "0000000000000000";
    let held = [
        ("CapInh:", none),
        ("CapPrm:", none),
        ("CapEff:", none),
        ("CapAmb:", none),
        ("NoNewPrivs:", "1"),
        ("Seccomp:", "2"),
    ]
    .into_iter()
    .filter(|(name, wanted)| field(name) != *wanted)
    .map(|(name, _)| format!("{name} {}", field(name)))
    .collect::<Vec<_>>();
    (!held.is_empty()).then(|| held.join(", "))
}

fn the_process_that_parses_holds_no_right_and_a_breaker_that_parses_unconfined_fails()
-> Result<(), Failed> {
    // Requirement (crashsecrets2, the coordinator's word of 2026-12-28 on
    // coretech-r35): what a crashed program's user shaped -- here a line of
    // maps and a control group of hostile text -- is parsed only by a
    // process that holds no capability, has no new privileges to gain and
    // no file access of its own. Technique: the handler's own helper handed
    // that text, read from without once it answered; the breaker, the same
    // work with no layer laid, read the same way. Oracle: the parser's
    // /proc/<pid>/status, and its list, which holds no call that opens a
    // file.
    let opens = ["open", "openat", "openat2", "creat", "open_by_handle_at"];
    let list = AllowList::read(SYSTEM_CALLS).map_err(|error| atomos_error::said(&error))?;
    if let Some(entry) = list
        .entries()
        .iter()
        .find(|entry| opens.contains(&entry.call.word()))
    {
        return Err(format!(
            "the list lets the helper open a file: {}",
            entry.call.word()
        )
        .into());
    }
    let hostile = Kept {
        instruction: 0x1800,
        user: 1000,
        program: b"/home/ada/) R 1 2 3".to_vec(),
        mapping: b"1000-2000 r-xp 0 fd:01 7 /home/ada/) R 5000-6000 r-xp 0 0 0 /x".to_vec(),
        group: b"0::/user.slice/user-1000.slice/user@1000.service/app.slice/) R.service\n".to_vec(),
    };
    let held = |path: &Path, arguments: &[&str]| -> Result<Option<String>, Failed> {
        let (mut channel, theirs) = UnixStream::pair().expect("a channel");
        let mut helper = started(path, arguments, &theirs, None)?;
        drop(theirs);
        channel.write_all(&hostile.framed()).expect("the frame");
        let answered = exchange::frame(&mut channel)
            .ok()
            .and_then(|body| exchange::answered(&body).ok());
        let information =
            std::fs::read_to_string(format!("/proc/self/fdinfo/{}", helper.pidfd().as_raw_fd()))
                .expect("the pidfd's information");
        let pid = atomos_peer::fdinfo::read(&information).expect("the helper's ID");
        let held = rights_held(pid);
        let _ = helper.end();
        match answered {
            Some(described) if described.user_unit.as_deref() == Some(") R.service") => Ok(held),
            other => Err(format!("{arguments:?} answered {other:?}").into()),
        }
    };
    let program = Path::new(env!("CARGO_BIN_EXE_atomos-crash-handler"));
    if let Some(held) = held(program, &[reading::ARGUMENT])? {
        return Err(format!("the helper parsed holding {held}").into());
    }
    if held(&this_binary(), &[PROBE, "unconfined"])?.is_none() {
        return Err("the breaker, parsing with no layer laid, was seen to hold no right".into());
    }
    Ok(())
}
