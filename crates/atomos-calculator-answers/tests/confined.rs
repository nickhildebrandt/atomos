// SPDX-License-Identifier: GPL-3.0-or-later

//! The answers helper's list of system calls, the trace of its reference
//! work; what each layer and limit of its confinement refuses -- the
//! security claim "the answers helper creates no socket, opens no path and
//! starts no program; its one channel is the descriptor it was handed"
//! (decision 0139, rules R18.5 and R22.52; its standard error, the
//! Calculator's, is handed to it beside the channel, as to every helper of
//! the decision, for why it could not confine itself); and the Calculator's side of
//! it, held to the shell's deadline: a helper that hangs, one that ends in
//! the middle of a question and one whose answer does not read each cost
//! one question, and the next starts another (decision 0262, M22.52).
//!
//! The helper of these tests is this binary itself, started as the probe:
//! its `main` takes its channel as the helper does, lays the layers it is
//! told -- the helper's own (`atomos_calculator_answers::confine`), the
//! same with a list of every call for the trace, or some of them -- and
//! then does the helper's work (`atomos_calculator_answers::work`) or an
//! attack, says what came of it on its channel and waits there until the
//! test ends it. Each breaker runs its attack under the layer that refuses
//! it and, as its control, without that layer, where it succeeds. Started
//! under a name of its own it is a helper that misbehaves: linked as
//! `silent`, confined as the helper is, it answers nothing; as `garbled`,
//! confined, it answers what does not read; as `crashing`, confined, it
//! makes a call off its list in its first question, and the filter ends
//! it; as `long`, confined, it answers past an answer's bound; as `once` it answers one question and ends at the next, and as
//! `ends` it answers one question and ends at once -- both without the
//! layers, whose filter would end them at their own end first.
//!
//! The list is `data/system-calls`, compiled into the helper:
//! `ATOMOS_BLESS=1` writes it again from the trace of the reference work.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use atomos_calculator_answers::{LIMITS, system_calls};
use atomos_calculator_model::answers;
use atomos_calculator_model::answers::answer::Answer;
use atomos_calculator_model::answers::answerer::{Answerer, Failure};
use atomos_calculator_model::answers::question::{self, Question};
use atomos_confinement::channel::Breach;
use atomos_confinement::helper::Given;
use atomos_confinement::launch::{Helper, Program};
use atomos_confinement::layers::{
    self, Confinement, forbid_privileges, limit_resources, restrict_access, restrict_system_calls,
};
use atomos_confinement::parent::Failure as Helped;
use atomos_confinement::runnable::Asked;
use atomos_confinement::system_calls::AllowList;
use atomos_confinement::trace;
use atomos_statistics::{Level, Sample};
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::io::retry_on_intr;
use atomos_syscall::net::{
    AddressFamily, RecvFlags, SendFlags, SocketType, recv, recvmsg, send, sendmsg, socket,
    socketpair,
};
use atomos_syscall::process::{ChildStatus, PidfdFlags};
use atomos_syscall::seccomp::SystemCall;
use atomos_syscall::time::Timespec;
use atomos_syscall_process::process::{Pid, Signal};
use atomos_test_harness::{Failed, Threads, Trial};
use atomos_testkit::golden::Judged;
use atomos_testkit::timeout::Timeout;

/// The first argument that makes this binary the probe.
const PROBE: &str = "probe";

/// The name a helper that answers nothing is linked as.
const SILENT: &str = "silent";

/// The name a helper that answers one question and ends is linked as.
const ONCE: &str = "once";

/// The name a helper that answers one question and ends at once is linked
/// as: a helper that ended while no question was asked.
const ENDS: &str = "ends";

/// The name a helper that a signal ends at its first question is linked
/// as.
const CRASHING: &str = "crashing";

/// The name a helper whose answers do not read is linked as.
const GARBLED: &str = "garbled";

/// The name a helper whose answer is longer than an answer may be is
/// linked as.
const LONG: &str = "long";

/// The helper's program itself, as the Calculator starts it.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-calculator-answers");

/// The name the helper itself is linked as: confined as it is, at its
/// work.
const HELPER: &str = "helper";

/// The list's file, beneath the manifest.
const LIST_FILE: &str = "data/system-calls";

/// The Calculator's wait for an answer in these tests: the provider's own
/// is shorter, and a test that holds it to its deadline names its own.
const WAIT: Duration = Timeout::Answer.duration();

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    let named = std::env::current_exe().ok().and_then(|path| {
        path.file_name()
            .map(|name| name.to_string_lossy().into_owned())
    });
    match named.as_deref() {
        Some(SILENT) => probe(&["helper".to_owned(), "silent".to_owned()]),
        Some(ONCE) => probe(&["none".to_owned(), "once".to_owned()]),
        Some(ENDS) => probe(&["none".to_owned(), "ends".to_owned()]),
        Some(CRASHING) => probe(&["helper".to_owned(), "crash".to_owned()]),
        Some(GARBLED) => probe(&["helper".to_owned(), "garbled".to_owned()]),
        Some(LONG) => probe(&["helper".to_owned(), "long".to_owned()]),
        Some(HELPER) => probe(&["helper".to_owned(), "work".to_owned()]),
        _ => {}
    }
    if arguments.get(1).map(String::as_str) == Some(PROBE) {
        probe(&arguments[2..]);
    }
    atomos_test_harness::main(Threads::Asked, |_| trials())
}

/// The tests, in their order.
fn trials() -> Vec<Trial> {
    vec![
        Trial::test(
            "the_list_is_the_trace_of_the_work",
            the_list_is_the_trace_of_the_work,
        ),
        Trial::test(
            "the_reference_work_runs_under_the_helper_s_own_list",
            the_reference_work_runs_under_the_helper_s_own_list,
        ),
        Trial::test(
            "landlock_refuses_the_helper_a_file_and_without_it_the_file_opens",
            landlock_refuses_the_helper_a_file_and_without_it_the_file_opens,
        ),
        Trial::test(
            "the_filter_ends_the_helper_at_a_socket_and_without_it_the_socket_is_made",
            the_filter_ends_the_helper_at_a_socket_and_without_it_the_socket_is_made,
        ),
        Trial::test(
            "the_filter_ends_the_helper_at_a_program_s_start_and_without_it_the_start_is_tried",
            the_filter_ends_the_helper_at_a_program_s_start_and_without_it_the_start_is_tried,
        ),
        Trial::test(
            "the_filter_lets_the_helper_map_no_memory_it_can_run_and_without_it_the_kernel_does",
            the_filter_lets_the_helper_map_no_memory_it_can_run_and_without_it_the_kernel_does,
        ),
        Trial::test(
            "the_helper_s_memory_is_bounded_and_without_the_limit_it_is_not",
            the_helper_s_memory_is_bounded_and_without_the_limit_it_is_not,
        ),
        Trial::test(
            "the_helper_s_descriptors_are_bounded_and_without_the_limit_they_are_not",
            the_helper_s_descriptors_are_bounded_and_without_the_limit_they_are_not,
        ),
        Trial::test(
            "a_write_into_a_file_ends_the_helper_and_without_the_limit_it_is_written",
            a_write_into_a_file_ends_the_helper_and_without_the_limit_it_is_written,
        ),
        Trial::test(
            "the_calculator_s_side_answers_from_the_helper_and_keeps_it_running",
            the_calculator_s_side_answers_from_the_helper_and_keeps_it_running,
        ),
        Trial::test(
            "a_question_whose_time_ran_out_is_not_asked",
            a_question_whose_time_ran_out_is_not_asked,
        ),
        Trial::test(
            "a_silent_helper_is_ended_at_the_deadline_and_the_next_question_starts_another",
            a_silent_helper_is_ended_at_the_deadline_and_the_next_question_starts_another,
        ),
        Trial::test(
            "a_helper_that_ends_costs_its_question_and_the_next_starts_another",
            a_helper_that_ends_costs_its_question_and_the_next_starts_another,
        ),
        Trial::test(
            "a_helper_that_ended_between_questions_costs_none",
            a_helper_that_ended_between_questions_costs_none,
        ),
        Trial::test(
            "an_answer_that_does_not_read_ends_the_helper",
            an_answer_that_does_not_read_ends_the_helper,
        ),
        Trial::test(
            "an_answer_past_its_bound_ends_the_helper",
            an_answer_past_its_bound_ends_the_helper,
        ),
        Trial::test(
            "the_program_says_its_version_and_the_commit_it_was_built_from",
            the_program_says_its_version_and_the_commit_it_was_built_from,
        ),
        Trial::test(
            "the_program_answers_and_its_filter_ends_it_once_its_work_is_done",
            the_program_answers_and_its_filter_ends_it_once_its_work_is_done,
        ),
        Trial::test(
            "a_helper_that_crashes_in_its_question_costs_that_question",
            a_helper_that_crashes_in_its_question_costs_that_question,
        ),
        Trial::test(
            "a_helper_that_cannot_be_started_is_said",
            a_helper_that_cannot_be_started_is_said,
        ),
        Trial::test(
            "a_question_that_does_not_read_ends_the_work",
            a_question_that_does_not_read_ends_the_work,
        ),
        Trial::test(
            "giac_answers_the_same_under_landlock_which_refuses_it_proc_and_sys",
            giac_answers_the_same_under_landlock_which_refuses_it_proc_and_sys,
        ),
        // A measurement, run by hand: "a measurement: run it with
        // --ignored when the engine, the helper or the layers change"
        // (measurement 0402).
        Trial::test("the_time_of_a_question_measured", || {
            the_time_of_a_question_measured();
            Ok(())
        })
        .with_ignored_flag(true),
    ]
}

// ---------------------------------------------------------------------------
// The probe's side.
// ---------------------------------------------------------------------------

/// `recv(2)` as a helper's list has it: `recvmsg(2)`, since the channel
/// takes its records so (`atomos_confinement::channel`); what was put into
/// `buffer` and how long the record was.
fn heard(
    channel: impl std::os::fd::AsFd,
    buffer: &mut [u8],
    flags: RecvFlags,
) -> Result<(usize, usize), atomos_syscall_process::Errno> {
    recvmsg(channel, buffer, flags).map(|received| (received.length, received.full_length))
}

/// The probe: its channel taken as the helper takes it, the layers
/// `arguments[0]` names laid, the action `arguments[1]` done and what came
/// of it said on the channel; then it waits until it is ended.
fn probe(arguments: &[String]) -> ! {
    let argument = |at: usize| arguments.get(at).map_or("", String::as_str);
    // Before any layer, as the helper takes it.
    let given = atomos_confinement::helper::given(&[]);
    let Ok(taken) = &given else {
        std::process::exit(90)
    };
    let channel = &taken.channel;
    let said = match lay(argument(0)) {
        Err(error) => Some(format!("layer {}", atomos_error::said(&error))),
        Ok(()) => act(argument(1), argument(2), taken),
    };
    if let Some(said) = said {
        let _ = send(channel, said.as_bytes());
    }
    let mut byte = [0_u8; 1];
    while matches!(heard(channel, &mut byte, RecvFlags::empty()), Ok((_, came)) if came > 0) {}
    std::process::exit(0);
}

/// What the probe does once its layers are laid, and what it says of it:
/// nothing where it answers on the channel itself. A mapping is asked by
/// its word (`atomos_confinement::runnable::Asked`): the helper is handed
/// no file, its channel alone, so that `executable` maps new memory to be
/// run.
fn act(action: &str, argument: &str, given: &Given) -> Option<String> {
    let refused = |error: std::io::Error| format!("refused {}", error.raw_os_error().unwrap_or(-1));
    let channel = &given.channel;
    match action {
        // The helper's work and its end, as its program has them
        // (`atomos_confinement::helper::main`): why the work ended said on
        // standard error, then its exit, a call off its list.
        "work" => {
            let ended = atomos_calculator_answers::work(given);
            layers::ended("the answers helper's work ended", &ended);
            std::process::exit(0);
        }
        "ready" => Some("ok".to_owned()),
        "open" => {
            Some(std::fs::File::open("/etc/hostname").map_or_else(refused, |_| "ok".to_owned()))
        }
        "socket" => Some(
            socket(AddressFamily::UNIX, SocketType::STREAM, None).map_or_else(
                |error| format!("refused {}", error.raw_os_error()),
                |_| "ok".to_owned(),
            ),
        ),
        "socket-pair" => Some(
            socketpair(AddressFamily::UNIX, SocketType::STREAM, None).map_or_else(
                |error| format!("refused {}", error.raw_os_error()),
                |_| "ok".to_owned(),
            ),
        ),
        "run" => Some(started_program()),
        "algebra" => Some(algebra()),
        "memory" => {
            let mut taken: Vec<u8> = Vec::new();
            Some(match taken.try_reserve_exact(1 << 30) {
                Ok(()) => "ok".to_owned(),
                Err(_) => "refused".to_owned(),
            })
        }
        "descriptors" => {
            let copies: Result<Vec<OwnedFd>, _> =
                (0..9).map(|_| atomos_syscall::io::dup(channel)).collect();
            Some(match copies {
                Ok(_) => "ok".to_owned(),
                Err(error) => format!("refused {}", error.raw_os_error()),
            })
        }
        "write" => Some(
            std::fs::write(argument, b"one byte too many")
                .map_or_else(refused, |()| "ok".to_owned()),
        ),
        "silent" => {
            let mut buffer = vec![0; question::MAXIMUM_QUESTION];
            while matches!(heard(channel, &mut buffer, RecvFlags::empty()), Ok((_, came)) if came > 0)
            {
            }
            None
        }
        "once" => {
            let mut buffer = vec![0; question::MAXIMUM_QUESTION];
            if let Ok((came, _)) = heard(channel, &mut buffer, RecvFlags::empty())
                && let Ok(question) = question::read(&buffer[..came])
            {
                let answer = answers::answered(&question, answers::BUDGET);
                let _ = send(channel, &answer.bytes());
            }
            let _ = heard(channel, &mut buffer, RecvFlags::empty());
            std::process::exit(3);
        }
        "ends" => {
            let mut buffer = vec![0; question::MAXIMUM_QUESTION];
            if let Ok((came, _)) = heard(channel, &mut buffer, RecvFlags::empty())
                && let Ok(question) = question::read(&buffer[..came])
            {
                let answer = answers::answered(&question, answers::BUDGET);
                let _ = send(channel, &answer.bytes());
            }
            std::process::exit(3);
        }
        "crash" => {
            let mut buffer = vec![0; question::MAXIMUM_QUESTION];
            let _ = heard(channel, &mut buffer, RecvFlags::empty());
            // A call off the list in the middle of the question: the
            // filter's end, as a helper meets it whose work strays.
            let _ = socketpair(AddressFamily::UNIX, SocketType::STREAM, None);
            None
        }
        "long" => {
            let mut buffer = vec![0; question::MAXIMUM_QUESTION];
            if heard(channel, &mut buffer, RecvFlags::empty()).is_ok() {
                let long = vec![b'='; 2 * answers::answer::MAXIMUM_ANSWER];
                let _ = send(channel, &long);
            }
            None
        }
        "garbled" => {
            let mut buffer = vec![0; question::MAXIMUM_QUESTION];
            if heard(channel, &mut buffer, RecvFlags::empty()).is_ok() {
                let _ = send(channel, b"4");
            }
            None
        }
        // What it says is what came of the mapping: what the kernel made,
        // or why it refused it.
        word => Some(Asked::named(word).map_or_else(
            || format!("unknown action {word:?}"),
            |asked| asked.said(None),
        )),
    }
}

/// What the Calculator asks Giac in [`algebra`]: its commands, `solve` of a
/// polynomial and of an equation of radicals among them, which Giac may
/// answer through its Groebner bases. No Groebner basis is asked by name: an
/// `atomos_giac::Input` holds no list, so `gbasis` and a system of
/// equations reach Giac through none.
const ALGEBRA: [&str; 5] = [
    "solve(v0^4-5*v0^2+6=0,v0)",
    "solve(sqrt(v0+1)+sqrt(v0)=3,v0)",
    "factor(v0^4-v1^4)",
    "integrate(v0*exp(v0),v0)",
    "simplify((v0^2-v1^2)/(v0-v1))",
];

/// What came of opening `/proc/self/clear_refs` for writing and reading
/// `/sys/devices/system/cpu/online` -- the kinds of place Giac 2.1.0-7's
/// Groebner bases write and read with more threads than one (its
/// `cocoa.cc:364` and `:293`) -- and Giac's answers to [`ALGEBRA`], in
/// one line: `clear_refs ok; sys ok; answers ...`.
fn algebra() -> String {
    let refused = |error: std::io::Error| format!("refused {}", error.raw_os_error().unwrap_or(-1));
    let clear_refs = std::fs::OpenOptions::new()
        .write(true)
        .open("/proc/self/clear_refs")
        .map_or_else(refused, |_| "ok".to_owned());
    let sys =
        std::fs::read("/sys/devices/system/cpu/online").map_or_else(refused, |_| "ok".to_owned());
    let answers = match atomos_giac::Giac::open() {
        Err(error) => format!("unopened {}", atomos_error::said(&error)),
        Ok(mut giac) => ALGEBRA
            .iter()
            .map(|text| {
                let answer = atomos_giac::Input::new(text)
                    .map_err(|error| atomos_error::said(&error))
                    .and_then(|input| {
                        giac.evaluate(&input)
                            .map_err(|error| atomos_error::said(&error))
                    });
                format!("{text} -> {answer:?}")
            })
            .collect::<Vec<_>>()
            .join("; "),
    };
    format!("clear_refs {clear_refs}; sys {sys}; answers {answers}")
}

/// A program started from inside the probe, `/bin/true` by the desktop's
/// one launcher, and what came of it: `ok`, or the error number of the
/// refusal.
#[expect(
    clippy::disallowed_methods,
    reason = "the test starts the helper by the launcher itself with descriptors of its choosing, as the case it makes needs and the one start of a helper never does (decision 0350)"
)]
fn started_program() -> String {
    let program = Program {
        path: Path::new("/bin/true"),
        arguments: &[],
        descriptors: &[],
        environment: &[],
    };
    match Helper::start(&program) {
        Ok(_) => "ok".to_owned(),
        Err(atomos_confinement::launch::Error::Start { source, .. }) => {
            format!("refused {}", source.raw_os_error())
        }
        Err(error) => format!("failed {}", atomos_error::said(&error)),
    }
}

/// The layers `layers` names laid: the helper's own; the helper's with a
/// list of every call, for the trace; none; or some of them by name.
fn lay(layers: &str) -> Result<(), layers::Error> {
    match layers {
        "helper" => {
            atomos_calculator_answers::confine();
            Ok(())
        }
        "traced" => {
            layers::confine(&Confinement {
                limits: LIMITS,
                system_calls: &AllowList::traced_run(),
                beneath: &[],
            });
            Ok(())
        }
        "none" => Ok(()),
        some => {
            let named: Vec<&str> = some.split(',').collect();
            if named.contains(&"limits") {
                limit_resources(&LIMITS)?;
            }
            if named.contains(&"privileges") {
                forbid_privileges()?;
            }
            if named.contains(&"access") {
                restrict_access(&[])?;
            }
            if named.contains(&"calls") {
                restrict_system_calls(&system_calls())?;
            }
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------
// The test's side.
// ---------------------------------------------------------------------------

/// The probe's environment: nothing of the test's but where a measurement
/// of coverage counts it (LLVM's continuous mode, decision 0139).
fn environment() -> Vec<OsString> {
    atomos_confinement::launch::environment()
}

/// This binary, as the probe's program.
fn this_binary() -> PathBuf {
    std::env::current_exe()
        .unwrap_or_else(|error| panic!("this test's binary: {}", atomos_error::said(&error)))
}

/// This binary linked under `name`, in a folder of this run's own under the
/// target directory: a helper the Calculator's side starts by its path,
/// which is this binary acting as `name` says. A hard link, never a copy
/// (§5d rule 36).
fn linked(name: &str) -> PathBuf {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("answers-{}", std::process::id()))
        .join(name);
    if !path.exists() {
        if let Some(folder) = path.parent() {
            std::fs::create_dir_all(folder)
                .unwrap_or_else(|error| panic!("a folder: {}", atomos_error::said(&error)));
        }
        // Another test may link it meanwhile.
        match atomos_testkit::links::hard(this_binary(), &path) {
            Err(error) if error.kind() != std::io::ErrorKind::AlreadyExists => {
                panic!("linked: {}", atomos_error::said(&error))
            }
            _ => {}
        }
    }
    path
}

/// A channel: the test's end and the probe's, `SOCK_SEQPACKET` as the
/// helper's.
fn channel() -> (OwnedFd, OwnedFd) {
    socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, None)
        .unwrap_or_else(|error| panic!("a channel: {}", atomos_error::said(&error)))
}

/// The probe's program: `arguments` after its first, its channel `theirs`
/// as descriptor 1, as the helper's parent hands it (decision 0350), and
/// the test's standard error as 2.
#[expect(
    clippy::disallowed_methods,
    reason = "the test's own standard error, handed to the probe as its descriptor 2, where a helper that could not confine itself says why: a channel handed to a child (CONTRIBUTING.md §6b)"
)]
fn started<T>(arguments: &[&str], theirs: &OwnedFd, then: impl FnOnce(&Program<'_>) -> T) -> T {
    started_saying(arguments, theirs, std::io::stderr().as_fd(), then)
}

/// The probe's program as [`started`] has it, `said` its descriptor 2:
/// where the test reads what the helper says of its end. A standard error
/// that is a file the helper may not write (its limit of a file's size is
/// none) ends it at its last word, `SIGXFSZ`, as the CI's test logs are.
fn started_saying<T>(
    arguments: &[&str],
    theirs: &OwnedFd,
    said: BorrowedFd<'_>,
    then: impl FnOnce(&Program<'_>) -> T,
) -> T {
    let mut all: Vec<&OsStr> = vec![OsStr::new(PROBE)];
    all.extend(arguments.iter().map(OsStr::new));
    let environment = environment();
    let environment: Vec<&OsStr> = environment.iter().map(OsString::as_os_str).collect();
    let descriptors: Vec<(BorrowedFd<'_>, RawFd)> = vec![(theirs.as_fd(), 1), (said, 2)];
    let binary = this_binary();
    then(&Program {
        path: &binary,
        arguments: &all,
        descriptors: &descriptors,
        environment: &environment,
    })
}

/// The next message on `channel`, within `within`: `None` where it closed.
fn received(channel: &OwnedFd, within: Duration) -> Option<Vec<u8>> {
    use atomos_syscall::event::{PollFd, PollFlags, poll};
    use atomos_syscall::time::Timespec;
    let timeout = Timespec {
        tv_sec: i64::try_from(within.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: 0,
    };
    let ready = poll(&mut [PollFd::new(channel, PollFlags::IN)], Some(&timeout))
        .unwrap_or_else(|error| panic!("a wait: {}", atomos_error::said(&error)));
    assert!(ready > 0, "nothing within {within:?}");
    let mut buffer = vec![0; answers::answer::MAXIMUM_ANSWER];
    match recv(channel, &mut buffer, RecvFlags::empty()) {
        Ok((0, _)) | Err(_) => None,
        Ok((put, _)) => Some(buffer[..put].to_vec()),
    }
}

/// The probe run with `arguments`: what it said, and how it ended --
/// ended by the test once it said it, unless it ended first.
#[expect(
    clippy::disallowed_methods,
    reason = "the test starts its probe, this binary as the helper, by the launcher itself with descriptors of its choosing, to break what the one start of a helper never does (decision 0350)"
)]
fn run(arguments: &[&str]) -> (Option<String>, ChildStatus) {
    let (channel, theirs) = channel();
    let mut helper = started(arguments, &theirs, Helper::start)
        .unwrap_or_else(|error| panic!("the probe: {}", atomos_error::said(&error)));
    drop(theirs);
    let said = received(&channel, Timeout::Answer.duration())
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned());
    let ended = match helper.wait_within(Duration::ZERO) {
        Ok(Some(status)) => status,
        _ => helper
            .end()
            .unwrap_or_else(|error| panic!("ended: {}", atomos_error::said(&error))),
    };
    (said, ended)
}

/// The questions of the reference work, each with whether it has a value:
/// a calculation, a conversion, a function, a radix of the person's, a
/// number written out, an error, a power past the search's bound.
fn reference() -> Vec<(Question, bool)> {
    [
        ("2+2", '.', true),
        ("1 inch in cm", '.', true),
        ("sqrt(2)*sin(30)", '.', true),
        ("1/4", ',', true),
        ("42", '.', false),
        ("2+", '.', false),
        ("2^1000000", '.', false),
    ]
    .into_iter()
    .map(|(expression, radix, valued)| {
        let question = Question::new(expression, radix)
            .unwrap_or_else(|error| panic!("{expression}: {}", atomos_error::said(&error)));
        (question, valued)
    })
    .collect()
}

/// The reference work asked of a helper on `channel`: whether every
/// question was answered as it should be, and what came where not.
fn asked_the_reference(channel: &OwnedFd) -> Result<(), String> {
    for (question, valued) in reference() {
        sendmsg(channel, &question.bytes(), &[], SendFlags::NOSIGNAL)
            .map_err(|error| atomos_error::said(&error))?;
        let bytes = received(channel, Timeout::Answer.duration())
            .ok_or_else(|| format!("{question:?}: the channel closed"))?;
        let answer = answers::answer::read(&bytes).map_err(|error| atomos_error::said(&error))?;
        if matches!(answer, Answer::Value(_)) != valued {
            return Err(format!("{question:?} answered {answer:?}"));
        }
    }
    Ok(())
}

/// Verifies: R18.5, R22.52. Technique: scenario (the reference work,
/// traced). Oracle: observation (the kernel's trace of the confined
/// helper's calls, against the list compiled in; decision 0139).
fn the_list_is_the_trace_of_the_work() -> Result<(), Failed> {
    let (ours, theirs) = channel();
    let mut traced = started(&["traced", "work"], &theirs, trace::traced)
        .map_err(|error| atomos_error::said(&error))?;
    drop(theirs);
    asked_the_reference(&ours)?;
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
    let made: Vec<SystemCall> = after
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let list = AllowList::read(atomos_calculator_answers::SYSTEM_CALLS)
        .map_err(|error| atomos_error::said(&error))?;
    // The list file held to the trace: the list it makes, written as a list
    // is, and where it is not, why (`AllowList::unlike`).
    atomos_testkit::golden::held_by(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(LIST_FILE),
        list.regenerated(&made).to_string(),
        |golden| {
            AllowList::unlike(&String::from_utf8_lossy(golden), &made)
                .unwrap_or_else(|error| Some(atomos_error::said(&error)))
                .map(Judged::Differs)
        },
    );
    Ok(())
}

/// Verifies: R18.5, R22.52. Technique: scenario (the reference work under
/// the helper's own list). Oracle: specification (the reference work's
/// answers; the helper still at work, ended by the test).
#[expect(
    clippy::disallowed_methods,
    reason = "the test starts the helper by the launcher itself with descriptors of its choosing, as the case it makes needs and the one start of a helper never does (decision 0350)"
)]
fn the_reference_work_runs_under_the_helper_s_own_list() -> Result<(), Failed> {
    let (ours, theirs) = channel();
    let mut helper = started(&["helper", "work"], &theirs, Helper::start)
        .map_err(|error| atomos_error::said(&error))?;
    drop(theirs);
    let asked = asked_the_reference(&ours);
    let ended = helper.end().map_err(|error| atomos_error::said(&error))?;
    if asked.is_err() || ended != ChildStatus::Killed(Signal::KILL) {
        return Err(
            format!("the reference work under the helper's list: {asked:?}, {ended:?}").into(),
        );
    }
    Ok(())
}

/// Verifies: R18.5, R22.52 (opens no path) for Giac, the coordinator's
/// ruling of 2026-12-31 on giac's -1 to -7: a refused write to
/// `/proc/self/clear_refs` and an unreadable `/sys` change none of Giac's
/// answers. Technique: breaker with control -- the Calculator's commands
/// asked of Giac under the helper's Landlock and no new privileges, where
/// both places are refused, and without layers, where both open; the
/// answers alike. Not under the helper's list of system calls, which is
/// the search's own trace and ends Giac at its first call off it: M12.58's
/// helper asks the same case under its own list. Oracle: specification
/// (Landlock: `EACCES`, 13); the answers without layers.
///
/// It runs Debian's Giac 1.9.0.93, which atomos-giac links today, and is
/// no proof of 2.1.0-7's code until M24.25 shows it against the line's
/// libgiac. What keeps 2.1.0-7's Groebner bases from those places is
/// atomos-giac's one thread (its `cocoa.cc:23804`, `:23818` and `:23862`
/// are behind more threads than one), which atomos-giac's
/// `giac_computes_with_one_thread_and_no_input_sets_another` holds.
fn giac_answers_the_same_under_landlock_which_refuses_it_proc_and_sys() -> Result<(), Failed> {
    let (confined, _) = run(&["privileges,access", "algebra"]);
    let (free, _) = run(&["none", "algebra"]);
    let confined = confined.ok_or("the confined probe said nothing")?;
    let free = free.ok_or("the probe without layers said nothing")?;
    let answers = |said: &str| {
        said.split_once("answers ")
            .map(|(_, answers)| answers.to_owned())
    };
    if !confined.starts_with("clear_refs refused 13; sys refused 13; answers ")
        || !free.starts_with("clear_refs ok; sys ok; answers ")
        || answers(&confined) != answers(&free)
        || free.contains("unopened")
    {
        return Err(format!("under Landlock: {confined}\nwithout layers: {free}").into());
    }
    Ok(())
}

/// Verifies: R18.5, R22.52 (opens no path). Technique: breaker with control.
/// Oracle: specification (Landlock: `EACCES`, 13).
fn landlock_refuses_the_helper_a_file_and_without_it_the_file_opens() -> Result<(), Failed> {
    let (said, _) = run(&["privileges,access", "open"]);
    if said.as_deref() != Some("refused 13") {
        return Err(format!("a file opened under Landlock: {said:?}").into());
    }
    let (said, _) = run(&["limits,privileges", "open"]);
    if said.as_deref() != Some("ok") {
        return Err(format!("a file opened without Landlock: {said:?}").into());
    }
    Ok(())
}

/// Verifies: R18.5, R22.52 (creates no socket). Technique: breaker with
/// control, a partition each of `socket` and `socketpair` -- a socket to
/// connect, or a pair to hand on. Oracle: specification (the filter's
/// end: `SIGSYS`).
fn the_filter_ends_the_helper_at_a_socket_and_without_it_the_socket_is_made() -> Result<(), Failed>
{
    for layers in ["privileges,calls", "helper"] {
        for attack in ["socket", "socket-pair"] {
            let (said, ended) = run(&[layers, attack]);
            if said.is_some() || ended != ChildStatus::Killed(Signal::SYS) {
                return Err(format!("{attack} made under {layers}: {said:?}, {ended:?}").into());
            }
        }
        // The control of the end: under the same layers the probe reaches
        // its action and speaks, so that the end above is the call's.
        let (said, ended) = run(&[layers, "ready"]);
        if said.as_deref() != Some("ok") || ended != ChildStatus::Killed(Signal::KILL) {
            return Err(format!("the probe ready under {layers}: {said:?}, {ended:?}").into());
        }
    }
    for attack in ["socket", "socket-pair"] {
        let (said, _) = run(&["limits,privileges,access", attack]);
        if said.as_deref() != Some("ok") {
            return Err(format!("no {attack} without the filter: {said:?}").into());
        }
    }
    Ok(())
}

/// Verifies: R18.5, R22.52 (starts no program). Technique: breaker with control.
/// Oracle: specification (the filter's end: `SIGSYS`; without it Landlock
/// refuses the program's file, `EACCES`, and the start is tried).
fn the_filter_ends_the_helper_at_a_program_s_start_and_without_it_the_start_is_tried()
-> Result<(), Failed> {
    let (said, ended) = run(&["helper", "run"]);
    if said.is_some() || ended != ChildStatus::Killed(Signal::SYS) {
        return Err(format!("a program started by the helper: {said:?}, {ended:?}").into());
    }
    let (said, _) = run(&["limits,privileges,access", "run"]);
    if said.as_deref() != Some("refused 13") {
        return Err(format!("the start without the filter: {said:?}").into());
    }
    Ok(())
}

/// Verifies: REQ-PERM-293. Technique: fault-injection. Oracle: mmap(2),
/// seccomp(2) -- the filter's `SIGSYS`.
///
/// The helper taken over by a question maps no new memory it can run: under its
/// own layers new memory mapped to be read and written runs -- its allocator's
/// way, as its work maps --, while new memory mapped to be run ends it by
/// `SIGSYS`. It is handed no file, its channel alone, so that no file of its
/// own can be mapped: the attack is new memory, which no `noexec` mount stands
/// before. The control: every layer but the filter, where the kernel lets it.
/// Memory made runnable after it was mapped is refused by the filter too, but
/// asked of no kernel until the owner grants `mprotect(2)` its place (mpr-1).
fn the_filter_lets_the_helper_map_no_memory_it_can_run_and_without_it_the_kernel_does()
-> Result<(), Failed> {
    atomos_testkit::runnable::refused("helper", "limits,privileges,access", |layers, word| {
        run(&[layers, word])
    })?;
    Ok(())
}

/// Verifies: R18.5, R22.52. Technique: breaker with control. Oracle:
/// specification (`RLIMIT_AS`: a gibibyte past the helper's quarter).
fn the_helper_s_memory_is_bounded_and_without_the_limit_it_is_not() -> Result<(), Failed> {
    let (said, _) = run(&["limits", "memory"]);
    if said.as_deref() != Some("refused") {
        return Err(format!("memory beyond the limit taken: {said:?}").into());
    }
    let (said, _) = run(&["privileges", "memory"]);
    if said.as_deref() != Some("ok") {
        return Err(format!("the control without the limit said {said:?}").into());
    }
    Ok(())
}

/// Verifies: R18.5, R22.52. Technique: breaker with control. Oracle:
/// specification (`RLIMIT_NOFILE`: nine more than its three are past its
/// eight; `EMFILE`, 24).
fn the_helper_s_descriptors_are_bounded_and_without_the_limit_they_are_not() -> Result<(), Failed> {
    let (said, _) = run(&["limits", "descriptors"]);
    if said.as_deref() != Some("refused 24") {
        return Err(format!("descriptors beyond the limit held: {said:?}").into());
    }
    let (said, _) = run(&["privileges", "descriptors"]);
    if said.as_deref() != Some("ok") {
        return Err(format!("the control without the limit said {said:?}").into());
    }
    Ok(())
}

/// Verifies: R18.5, R22.52. Technique: breaker with control. Oracle:
/// specification (`RLIMIT_FSIZE` of nought: `SIGXFSZ`).
fn a_write_into_a_file_ends_the_helper_and_without_the_limit_it_is_written() -> Result<(), Failed> {
    let directory = tempfile::Builder::new()
        .prefix("answers-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .map_err(|error| atomos_error::said(&error))?;
    let file = directory.path().join("written");
    let target = file.to_string_lossy().into_owned();
    let (said, ended) = run(&["limits", "write", &target]);
    if said.is_some() || ended != ChildStatus::Killed(Signal::XFSZ) {
        return Err(format!("a write under the limit: {said:?}, {ended:?}").into());
    }
    let (said, _) = run(&["privileges", "write", &target]);
    if said.as_deref() != Some("ok")
        || std::fs::read(&file).map(|bytes| bytes.len()).ok() != Some(17)
    {
        return Err(format!("the control without the limit said {said:?}").into());
    }
    Ok(())
}

/// A question of `expression` in decimal with a point.
fn question(expression: &str) -> Question {
    Question::new(expression, '.')
        .unwrap_or_else(|error| panic!("{expression}: {}", atomos_error::said(&error)))
}

/// Verifies: R21.6. Technique: state transition (no helper, a helper
/// started by the first question, the same one answering the next).
/// Oracle: specification (the answers: the arithmetic and the unit
/// definitions' exact factors).
fn the_calculator_s_side_answers_from_the_helper_and_keeps_it_running() -> Result<(), Failed> {
    // The probe acting as the helper itself: confined, at work.
    let program = linked_helper();
    let mut answerer = Answerer::new(&program);
    if answerer.is_running() {
        return Err("a helper ran before the first question".into());
    }
    let first = answerer.ask(&question("2+3*4"), WAIT);
    let second = answerer.ask(&question("1 inch in cm"), WAIT);
    if first.as_ref().ok() != Some(&Answer::Value("14".to_owned()))
        || second.as_ref().ok() != Some(&Answer::Value("2.54".to_owned()))
        || !answerer.is_running()
    {
        return Err(format!("answered {first:?}, {second:?}").into());
    }
    answerer.end();
    if answerer.is_running() {
        return Err("the helper ran on after its end".into());
    }
    Ok(())
}

/// Verifies: R21.6 (the shell's deadline). Technique: state transition (a
/// helper at work; a question whose deadline passed before it was asked;
/// the next). Oracle: specification (the answers; the helper neither asked
/// nor ended by the late one: its next answer comes from it).
fn a_question_whose_time_ran_out_is_not_asked() -> Result<(), Failed> {
    let mut answerer = Answerer::new(linked_helper());
    let first = answerer.ask(&question("2+2"), WAIT);
    let passed = std::time::Instant::now();
    let late = answerer.ask_by(&question("3+3"), passed);
    let running = answerer.is_running();
    let next = answerer.ask(&question("4+4"), WAIT);
    if first.as_ref().ok() != Some(&Answer::Value("4".to_owned()))
        || !matches!(late, Err(Failure::Late))
        || !running
        || next.as_ref().ok() != Some(&Answer::Value("8".to_owned()))
    {
        return Err(format!("answered {first:?}, {late:?} ({running}), {next:?}").into());
    }
    Ok(())
}

/// The probe linked as the helper itself: started without arguments, it
/// acts as `work` under the helper's own layers.
fn linked_helper() -> PathBuf {
    linked(HELPER)
}

/// Verifies: R21.6 (a hung provider held to the shell's deadline).
/// Technique: state transition (a silent helper, its deadline, a working
/// one after it). Oracle: specification (decision 0262 point 6: an answer
/// past the deadline is none, the deadline's own failure, and the helper
/// ended; the next question is answered).
fn a_silent_helper_is_ended_at_the_deadline_and_the_next_question_starts_another()
-> Result<(), Failed> {
    let mut silent = Answerer::new(linked(SILENT));
    let within = Duration::from_millis(250);
    let asked = silent.ask(&question("2+2"), within);
    if !matches!(asked, Err(Failure::Helper(Helped::Deadline { within: deadline, .. })) if deadline == within)
        || silent.is_running()
    {
        return Err(format!("a silent helper: {asked:?}").into());
    }
    // The control: a helper that answers is answered within the same.
    let mut working = Answerer::new(linked_helper());
    let asked = working.ask(&question("2+2"), Timeout::Answer.duration());
    if asked.as_ref().ok() != Some(&Answer::Value("4".to_owned())) {
        return Err(format!("a working helper: {asked:?}").into());
    }
    Ok(())
}

/// Verifies: R21.6 (a crashed provider). Technique: state transition (a
/// helper that answers, ends, and is started again). Oracle:
/// specification (the answers; the helper's exit status, 3).
fn a_helper_that_ends_costs_its_question_and_the_next_starts_another() -> Result<(), Failed> {
    let mut answerer = Answerer::new(linked(ONCE));
    let first = answerer.ask(&question("2+2"), WAIT);
    let second = answerer.ask(&question("3+3"), WAIT);
    let third = answerer.ask(&question("4+4"), WAIT);
    if first.as_ref().ok() != Some(&Answer::Value("4".to_owned()))
        || !matches!(
            &second,
            Err(Failure::Helper(Helped::Ended { ending, .. })) if ending.0 == ChildStatus::Exited(3)
        )
        || third.as_ref().ok() != Some(&Answer::Value("8".to_owned()))
    {
        return Err(format!("answered {first:?}, {second:?}, {third:?}").into());
    }
    Ok(())
}

/// Verifies: R21.6 (a crashed provider). Technique: state transition (a
/// helper that answers and ends while no question is asked, as the kernel's
/// out-of-memory killer ends one between two queries). Oracle:
/// specification (the answers: the question after its end is answered by
/// another helper, not lost).
fn a_helper_that_ended_between_questions_costs_none() -> Result<(), Failed> {
    let mut answerer = Answerer::new(linked(ENDS));
    let first = answerer.ask(&question("2+2"), WAIT);
    // Its end waited for, so that the next question comes after it: by
    // its pidfd, ready once it has ended (`pidfd_open(2)`).
    let pid = child_named(ENDS).ok_or("the helper is no child of the test's")?;
    let process = atomos_syscall::process::pidfd_open(pid, PidfdFlags::empty())
        .map_err(|error| atomos_error::said(&error))?;
    let mut ready = [PollFd::new(&process, PollFlags::IN)];
    let bound = Timeout::Answer.duration();
    let within = Timespec {
        tv_sec: i64::try_from(bound.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: 0,
    };
    let woken = retry_on_intr(|| poll(&mut ready, Some(&within)))
        .map_err(|error| atomos_error::said(&error))?;
    let second = answerer.ask(&question("3+3"), WAIT);
    if first.as_ref().ok() != Some(&Answer::Value("4".to_owned()))
        || woken != 1
        || second.as_ref().ok() != Some(&Answer::Value("6".to_owned()))
    {
        return Err(format!("answered {first:?}, ended {woken}, answered {second:?}").into());
    }
    Ok(())
}

/// The process ID of the test's child that runs as `name`, the probe
/// linked under it: each process's status names its parent and its name.
fn child_named(name: &str) -> Option<Pid> {
    let parent = std::process::id().to_string();
    std::fs::read_dir("/proc")
        .ok()?
        .flatten()
        .find_map(|entry| {
            let raw: i32 = entry.file_name().to_str()?.parse().ok()?;
            let status = std::fs::read_to_string(entry.path().join("status")).ok()?;
            let field = |key: &str| {
                status
                    .lines()
                    .find_map(|line| line.strip_prefix(key))
                    .map(str::trim)
            };
            (field("Name:") == Some(name) && field("PPid:") == Some(parent.as_str()))
                .then(|| Pid::from_raw(raw))
                .flatten()
        })
}

/// Verifies: R21.6 (a crashed provider). Technique: partition (a helper a
/// signal ends in the middle of its question). Oracle: specification (the
/// filter's end, `SIGSYS`; no helper left running).
fn a_helper_that_crashes_in_its_question_costs_that_question() -> Result<(), Failed> {
    let mut answerer = Answerer::new(linked(CRASHING));
    let asked = answerer.ask(&question("2+2"), WAIT);
    let crashed = matches!(
        &asked,
        Err(Failure::Helper(Helped::Ended { ending, .. })) if ending.0 == ChildStatus::Killed(Signal::SYS)
    );
    if !crashed || answerer.is_running() {
        return Err(format!("a crashing helper: {asked:?}").into());
    }
    Ok(())
}

/// Verifies: R18.2. Technique: partition (an answer that does not read).
/// Oracle: specification (the answer's form: no mark).
fn an_answer_that_does_not_read_ends_the_helper() -> Result<(), Failed> {
    let mut answerer = Answerer::new(linked(GARBLED));
    let asked = answerer.ask(&question("2+2"), WAIT);
    if !matches!(asked, Err(Failure::Helper(Helped::Breach { .. }))) || answerer.is_running() {
        return Err(format!("a garbled answer: {asked:?}").into());
    }
    Ok(())
}

/// Verifies: R18.2. Technique: boundary (an answer twice as long as an
/// answer may be, read as far as the bound and a byte). Oracle:
/// specification (the answer's bound, `MAXIMUM_ANSWER`; the helper
/// ended).
fn an_answer_past_its_bound_ends_the_helper() -> Result<(), Failed> {
    let mut answerer = Answerer::new(linked(LONG));
    let asked = answerer.ask(&question("2+2"), WAIT);
    let bound = answers::answer::MAXIMUM_ANSWER;
    let refused = matches!(
        &asked,
        Err(Failure::Helper(Helped::Frame {
            breach: Breach::Oversized { length, longest },
            ..
        })) if *length > bound && *longest == bound
    );
    if !refused || answerer.is_running() {
        return Err(format!("a long answer: {asked:?}").into());
    }
    Ok(())
}

/// Requirement: every program names its exact version and commit
/// (decision 0068). Technique: one run of the built program. Oracle: the
/// decision's line, as `atomos_version::Identity` writes it for the name.
fn the_program_says_its_version_and_the_commit_it_was_built_from() -> Result<(), Failed> {
    let out = atomos_testkit::run::Run::new(PROGRAM)
        .args(["--version"])
        .output()
        .map_err(|error| atomos_error::said(&error))?;
    let line = format!(
        "{}\n",
        atomos_version::Identity::of("atomos-calculator-answers")
    );
    if !out.status.success()
        || String::from_utf8_lossy(&out.stdout) != line
        || !out.stderr.is_empty()
    {
        return Err(format!("{out:?}").into());
    }
    Ok(())
}

/// Verifies: R21.6, R18.2. Technique: state transition (the program as the
/// Calculator starts it: a question answered; a question whose asker
/// closed its end before the answer; and the program handed no channel at
/// all). Oracle: specification (the arithmetic; decision 0139: a confined
/// helper does not end by itself -- its end is a call off its list, and
/// its filter ends it there, `SIGSYS`).
#[expect(
    clippy::disallowed_methods,
    reason = "the test starts the helper by the launcher itself with descriptors of its choosing, as the case it makes needs and the one start of a helper never does (decision 0350)"
)]
fn the_program_answers_and_its_filter_ends_it_once_its_work_is_done() -> Result<(), Failed> {
    let environment = environment();
    let environment: Vec<&OsStr> = environment.iter().map(OsString::as_os_str).collect();
    let (ours, theirs) = channel();
    let mut helper = Helper::start(&Program {
        path: Path::new(PROGRAM),
        arguments: &[],
        descriptors: &[(theirs.as_fd(), 1)],
        environment: &environment,
    })
    .map_err(|error| atomos_error::said(&error))?;
    drop(theirs);
    let send = |expression: &str| {
        sendmsg(
            &ours,
            &question(expression).bytes(),
            &[],
            SendFlags::NOSIGNAL,
        )
        .map_err(|error| atomos_error::said(&error))
    };
    send("2+2")?;
    let answered = received(&ours, WAIT);
    // The next question's asker goes before its answer: the answer finds no
    // one, and the work ends.
    send("3+3")?;
    drop(ours);
    let ended = helper
        .wait_within(WAIT)
        .map_err(|error| atomos_error::said(&error))?;
    // Handed no channel, descriptor 1 not open: nothing to work on.
    let mut alone = Helper::start(&Program {
        path: Path::new(PROGRAM),
        arguments: &[],
        descriptors: &[],
        environment: &environment,
    })
    .map_err(|error| atomos_error::said(&error))?;
    let alone_ended = alone
        .wait_within(WAIT)
        .map_err(|error| atomos_error::said(&error))?;
    let filtered = Some(ChildStatus::Killed(Signal::SYS));
    if answered != Some(Answer::Value("4".to_owned()).bytes())
        || ended != filtered
        || alone_ended != filtered
    {
        return Err(
            format!("answered {answered:?}, ended {ended:?}, alone {alone_ended:?}").into(),
        );
    }
    Ok(())
}

/// Verifies: R21.6. Technique: partition (a helper that is not there).
/// Oracle: specification (the launcher's refusal).
fn a_helper_that_cannot_be_started_is_said() -> Result<(), Failed> {
    let mut answerer = Answerer::new("/nonexistent/atomos-calculator-answers");
    let asked = answerer.ask(&question("2+2"), WAIT);
    if !matches!(asked, Err(Failure::Helper(Helped::Start { .. }))) || answerer.is_running() {
        return Err(format!("a helper not there: {asked:?}").into());
    }
    Ok(())
}

/// Verifies: R18.2, decision 0350. Technique: partition (a datagram that
/// is no question, one past the bound). Oracle: specification (a request
/// that does not read or breaks the channel ends the helper's work, as
/// its parent never sends one; it says why on its standard error, a pipe
/// here, and its filter ends it at its exit, SIGSYS).
#[expect(
    clippy::disallowed_methods,
    reason = "the test starts the helper by the launcher itself with descriptors of its choosing, as the case it makes needs and the one start of a helper never does (decision 0350)"
)]
fn a_question_that_does_not_read_ends_the_work() -> Result<(), Failed> {
    let refused = "<3>[helper-work-ended] the answers helper's work ended: a request was refused:";
    for (datagram, why) in [
        (
            b"no radix".to_vec(),
            "a message does not read: a question without its radix's line".to_owned(),
        ),
        (
            vec![b'1'; question::MAXIMUM_QUESTION + 8],
            format!(
                "a message of {} bytes came, longer than the {} its kind may be",
                question::MAXIMUM_QUESTION + 8,
                question::MAXIMUM_QUESTION
            ),
        ),
    ] {
        let (ours, theirs) = channel();
        let (mut said, standard_error) =
            std::io::pipe().map_err(|error| atomos_error::said(&error))?;
        let mut helper = started_saying(
            &["helper", "work"],
            &theirs,
            standard_error.as_fd(),
            Helper::start,
        )
        .map_err(|error| atomos_error::said(&error))?;
        drop((theirs, standard_error));
        sendmsg(&ours, &datagram, &[], SendFlags::NOSIGNAL)
            .map_err(|error| atomos_error::said(&error))?;
        let answered = received(&ours, Timeout::Answer.duration());
        let ended = helper
            .wait_within(Timeout::Answer.duration())
            .map_err(|error| atomos_error::said(&error))?;
        if answered.is_some() || ended != Some(ChildStatus::Killed(Signal::SYS)) {
            return Err(format!("answered {answered:?}, ended {ended:?}").into());
        }
        drop(helper);
        let mut line = String::new();
        std::io::Read::read_to_string(&mut said, &mut line)
            .map_err(|error| atomos_error::said(&error))?;
        if line != format!("{refused} {why}\n") {
            return Err(format!("its standard error said {line:?}").into());
        }
    }
    Ok(())
}

/// Verifies: R21.6. Technique: scenario (the reference questions, rounds
/// of them). Oracle: observation (the time each took; measurement 0402).
///
/// The time a question takes, the Calculator's side's wait from the
/// question sent to the answer read, measured against research
/// central-search §4.2's tier of answers, 30 ms (measurement 0402): the
/// helper's start with its first question, and then each of the reference
/// questions asked of the running helper, rounds of them, their
/// percentiles said. The processor's and the machine's load are the
/// reader's to note beside the figures.
#[expect(
    clippy::print_stdout,
    reason = "the trial's figures, which the test harness shows with the trial, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn the_time_of_a_question_measured() {
    const ROUNDS: usize = 60;
    let questions = reference();
    let mut answerer = Answerer::new(linked_helper());
    let started = std::time::Instant::now();
    let first = answerer.ask(&question("2+2"), WAIT);
    let start = started.elapsed();
    assert!(first.is_ok(), "the first question: {first:?}");
    let mut times: Vec<Duration> = Vec::with_capacity(ROUNDS * questions.len());
    for _ in 0..ROUNDS {
        for (question, _) in &questions {
            let asked = std::time::Instant::now();
            let answer = answerer.ask(question, WAIT);
            times.push(asked.elapsed());
            assert!(answer.is_ok(), "{question:?}: {answer:?}");
        }
    }
    let all = in_nanoseconds(&times);
    let at = |level: Level| time(all.quantile_rounded(level));
    println!("the helper started and answered its first question in {start:?}");
    println!(
        "{} questions of the running helper: p50 {:?}, p95 {:?}, p99 {:?}, the most {:?}",
        all.count(),
        at(Level::MEDIAN),
        at(Level::percent::<95>()),
        at(Level::percent::<99>()),
        time(all.most_rounded())
    );
    for (question, _) in &questions {
        let each: Vec<Duration> = (0..ROUNDS)
            .map(|_| {
                let asked = std::time::Instant::now();
                let _ = answerer.ask(question, WAIT);
                asked.elapsed()
            })
            .collect();
        let each = in_nanoseconds(&each);
        println!(
            "{:?}: p50 {:?}, the most {:?}",
            question.expression(),
            time(each.median_rounded()),
            time(each.most_rounded())
        );
    }
}

/// `times` in nanoseconds, a sample whose quantiles are the one
/// definition's ([`Sample::quantile`], Hyndman and Fan's eighth).
fn in_nanoseconds(times: &[Duration]) -> Sample {
    let nanoseconds: Vec<i64> = times
        .iter()
        .map(|time| i64::try_from(time.as_nanos()).expect("nanoseconds within i64"))
        .collect();
    Sample::of_integers(&nanoseconds).expect("a time or more")
}

/// The time of `nanoseconds`, a quantile of [`in_nanoseconds`].
fn time(nanoseconds: i64) -> Duration {
    Duration::from_nanos(u64::try_from(nanoseconds).expect("a time no less than nought"))
}
