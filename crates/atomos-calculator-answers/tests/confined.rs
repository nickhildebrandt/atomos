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
//! layers, whose filter would end them at their own end first. Each of
//! these says it is ready first, as the helper does. As `unready` it says
//! an answer where its word that it is ready belongs; as `gone` it ends at
//! its start, before that word; and as `kept`, it is the helper
//! held at its start until the test releases it through a named pipe
//! beside its link: its word that it is ready comes only once the test has
//! seen it start and let it go, by an event and never by a pause.
//!
//! The list is `data/system-calls`, compiled into the helper:
//! `ATOMOS_BLESS=1` writes it again from the trace of the reference work.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use atomos_calculator_answers::{LIMITS, system_calls};
use atomos_calculator_model::answers;
use atomos_calculator_model::answers::answer::Answer;
use atomos_calculator_model::answers::answerer::{Answerer, Bounds, Failure, IDLE};
use atomos_calculator_model::answers::question::{self, Question};
use atomos_confinement::channel::{Breach, Channel, FRAMED, Handed};
use atomos_confinement::helper::{Ended, Given};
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

/// The name a helper that says an answer where its word that it is ready
/// belongs is linked as.
const UNREADY: &str = "unready";

/// The name a helper that ends at its start, before it says it is ready,
/// is linked as.
const GONE: &str = "gone";

/// The name the helper held at its start until the test releases it is
/// linked as, for the question it was not ready for in time.
const KEPT: &str = "kept";

/// The helper's program itself, as the Calculator starts it.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-calculator-answers");

/// The name the helper itself is linked as: confined as it is, at its
/// work.
const HELPER: &str = "helper";

/// The list's file, beneath the manifest.
const LIST_FILE: &str = "data/system-calls";

/// The Calculator's wait for an answer in these tests: the search's own
/// ([`answers::WAIT`]) is shorter, and a test that holds it to its
/// deadline names its own.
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
        Some(UNREADY) => probe(&["helper".to_owned(), "unready".to_owned()]),
        Some(GONE) => std::process::exit(4),
        Some(KEPT) => {
            held(KEPT);
            probe(&["helper".to_owned(), "work".to_owned()]);
        }
        _ => {}
    }
    if arguments.get(1).map(String::as_str) == Some(PROBE) {
        probe(&arguments[2..]);
    }
    atomos_test_harness::main(Threads::Asked, |_| trials())
}

/// The tests, in their order: the confinement's, then the Calculator's
/// side's ([`answerer_trials`]).
fn trials() -> Vec<Trial> {
    let mut trials = vec![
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
    ];
    trials.extend(answerer_trials());
    trials
}

/// The tests of the Calculator's side of the helper, in their order.
fn answerer_trials() -> Vec<Trial> {
    vec![
        Trial::test(
            "the_calculator_s_side_answers_from_the_helper_and_keeps_it_running",
            the_calculator_s_side_answers_from_the_helper_and_keeps_it_running,
        ),
        Trial::test(
            "a_question_whose_time_ran_out_is_not_asked",
            a_question_whose_time_ran_out_is_not_asked,
        ),
        Trial::test(
            "a_helper_asked_within_its_idle_time_is_kept_by_a_rest",
            a_helper_asked_within_its_idle_time_is_kept_by_a_rest,
        ),
        Trial::test(
            "a_question_that_came_while_the_helper_started_is_asked_once_it_is_ready",
            a_question_that_came_while_the_helper_started_is_asked_once_it_is_ready,
        ),
        Trial::test(
            "a_helper_not_ready_in_time_is_kept_and_answers_the_next_question_alone",
            a_helper_not_ready_in_time_is_kept_and_answers_the_next_question_alone,
        ),
        Trial::test(
            "a_first_word_that_is_no_readiness_ends_the_helper",
            a_first_word_that_is_no_readiness_ends_the_helper,
        ),
        Trial::test(
            "a_helper_that_ends_at_its_start_is_said_and_not_kept",
            a_helper_that_ends_at_its_start_is_said_and_not_kept,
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
            "the_helper_s_work_says_its_word_then_answers_until_its_channel_closes",
            the_helper_s_work_says_its_word_then_answers_until_its_channel_closes,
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
        // A measurement, run by hand on a machine loaded as it says
        // (measurement 0554).
        Trial::test(
            "the_first_answer_of_a_helper_started_for_it_measured",
            || {
                the_first_answer_of_a_helper_started_for_it_measured();
                Ok(())
            },
        )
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
        other => misbehaved(other, channel),
    }
}

/// What the probe does as a helper that misbehaves on its channel, once
/// its layers are laid -- each but `unready` says it is ready first, as
/// the helper does --, and what it says of it.
fn misbehaved(action: &str, channel: &Handed) -> Option<String> {
    match action {
        "silent" => {
            let _ = atomos_calculator_answers::ready(channel);
            let mut buffer = vec![0; question::MAXIMUM_QUESTION];
            while matches!(heard(channel, &mut buffer, RecvFlags::empty()), Ok((_, came)) if came > 0)
            {
            }
            None
        }
        "once" => {
            let _ = atomos_calculator_answers::ready(channel);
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
            let _ = atomos_calculator_answers::ready(channel);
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
            let _ = atomos_calculator_answers::ready(channel);
            let mut buffer = vec![0; question::MAXIMUM_QUESTION];
            let _ = heard(channel, &mut buffer, RecvFlags::empty());
            // A call off the list in the middle of the question: the
            // filter's end, as a helper meets it whose work strays.
            let _ = socketpair(AddressFamily::UNIX, SocketType::STREAM, None);
            None
        }
        "long" => {
            let _ = atomos_calculator_answers::ready(channel);
            let mut buffer = vec![0; question::MAXIMUM_QUESTION];
            if heard(channel, &mut buffer, RecvFlags::empty()).is_ok() {
                let long = vec![b'='; 2 * answers::answer::MAXIMUM_ANSWER];
                let _ = send(channel, &long);
            }
            None
        }
        "garbled" => {
            let _ = atomos_calculator_answers::ready(channel);
            let mut buffer = vec![0; question::MAXIMUM_QUESTION];
            if heard(channel, &mut buffer, RecvFlags::empty()).is_ok() {
                let _ = send(channel, b"4");
            }
            None
        }
        "unready" => {
            let _ = send(channel, &Answer::Value("4".to_owned()).bytes());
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

/// The probe linked as `name` held at its start, before its layers and its
/// word that it is ready: the named pipe beside its link ([`release`]),
/// read until the test has opened and closed it.
fn held(name: &str) {
    if let Some(folder) = std::env::current_exe()
        .ok()
        .and_then(|link| link.parent().map(Path::to_path_buf))
    {
        let _ = std::fs::read(folder.join(format!("{name}.release")));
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

/// The named pipe the probe linked as `name` is held at its start by,
/// made beside its link before it starts.
fn release_pipe(name: &str) -> PathBuf {
    let path = linked(name).with_file_name(format!("{name}.release"));
    atomos_testkit::told::pipe(&path);
    path
}

/// The probe held at its start released ([`held`]): its named pipe at
/// `pipe` opened for writing and closed, on a thread of its own, since the
/// open waits until the probe has opened its end -- the event that it is
/// held. The answer is the thread's word that it did, waited for within an
/// answer's bound.
fn release(pipe: PathBuf) -> mpsc::Receiver<Result<(), String>> {
    let (released, heard) = mpsc::channel();
    std::thread::spawn(move || {
        let opened = std::fs::OpenOptions::new()
            .write(true)
            .open(&pipe)
            .map(drop)
            .map_err(|error| atomos_error::said(&error));
        let _ = released.send(opened);
    });
    heard
}

/// Whether the release ([`release`]) was done within an answer's bound.
fn released(heard: &mpsc::Receiver<Result<(), String>>) -> Result<(), String> {
    heard
        .recv_timeout(Timeout::Answer.duration())
        .map_err(|_| "the held helper was not released".to_owned())?
}

/// The bounds of a question that came now: its answer waited for [`WAIT`]
/// once the helper can answer, and shown as long as a program the test
/// starts may take ([`Timeout::Start`]), so that a helper still starting
/// is waited for the difference.
fn now() -> Bounds {
    Bounds {
        came: Instant::now(),
        answer_within: WAIT,
        shown_within: Timeout::Start.duration(),
    }
}

/// The helper's word that it is ready, read from `channel` before its
/// first answer.
fn readied(channel: &OwnedFd) -> Result<(), String> {
    let word = received(channel, Timeout::Answer.duration())
        .ok_or("the channel closed before the helper was ready")?;
    answers::answer::ready(&word).map_err(|error| atomos_error::said(&error))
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
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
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
        Ok(came) if came.length > 0 => Some(buffer[..came.length].to_vec()),
        _ => None,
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

/// The reference work asked of a helper on `channel`, once it said it is
/// ready: whether every question was answered as it should be, and what
/// came where not.
fn asked_the_reference(channel: &OwnedFd) -> Result<(), String> {
    readied(channel)?;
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
    let first = answerer.ask(&question("2+3*4"), &now());
    let second = answerer.ask(&question("1 inch in cm"), &now());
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
    let first = answerer.ask(&question("2+2"), &now());
    // A wait that ran out as the question came, the helper ready by then.
    let late = answerer.ask(
        &question("3+3"),
        &Bounds {
            answer_within: Duration::ZERO,
            ..now()
        },
    );
    let running = answerer.is_running();
    let next = answerer.ask(&question("4+4"), &now());
    if first.as_ref().ok() != Some(&Answer::Value("4".to_owned()))
        || !matches!(late, Err(Failure::Late))
        || !running
        || next.as_ref().ok() != Some(&Answer::Value("8".to_owned()))
    {
        return Err(format!("answered {first:?}, {late:?} ({running}), {next:?}").into());
    }
    Ok(())
}

/// Verifies: R21.6 (an answer that comes a moment late is not thrown
/// away). Technique: state transition (a question whose whole wait had run
/// out from when it came, as one that waited for the app's own start; the
/// helper started for it; its word; the question asked). The lateness is
/// the question's own: it came a whole wait before the helper's start
/// began, which no start, however quick, gives back; a start held past
/// that by an event is `kept`'s. Oracle: specification (the helper's start
/// counts in no question's wait: the wait runs from the helper's word, so
/// the question is asked once the helper is ready, and answered -- counted
/// from the question, it would be given nothing; measurement 0554).
fn a_question_that_came_while_the_helper_started_is_asked_once_it_is_ready() -> Result<(), Failed> {
    let mut answerer = Answerer::new(linked_helper());
    // Its wait run out from when it came: counted from the question, the
    // start would leave it no time at all.
    let came = Instant::now()
        .checked_sub(WAIT)
        .ok_or("the clock began less than a wait ago")?;
    let asked = answerer.ask(
        &question("2+3"),
        &Bounds {
            came,
            answer_within: WAIT,
            shown_within: WAIT + Timeout::Start.duration(),
        },
    );
    if asked.as_ref().ok() != Some(&Answer::Value("5".to_owned())) {
        return Err(format!("a question that came while the helper started: {asked:?}").into());
    }
    Ok(())
}

/// Verifies: R21.6 (the shell's deadline; a slow start costs no later
/// question; an outdated question's answer is never shown). Technique:
/// state transition (a helper held at its start; a question with no time
/// to be asked, and one whose time runs out while it waits; the release;
/// the next question; then one that came before the helper was ready, its
/// time to be asked past). Oracle: specification (a question a helper was
/// not ready for in time is not asked, its time's end said as the cause,
/// and the helper is kept, not ended: the next question is answered by
/// it, its own answer and not an outdated question's -- a helper started
/// again would be held at its start for good, its pipe closed, and answer
/// nothing; a question that came with one the helper got ready too late
/// for is not asked of it either, though it is ready by then).
fn a_helper_not_ready_in_time_is_kept_and_answers_the_next_question_alone() -> Result<(), Failed> {
    let pipe = release_pipe(KEPT);
    let mut answerer = Answerer::new(linked(KEPT));
    // No time to be asked at all: what is shown is the answer's wait.
    let unwaited = answerer.ask(
        &question("2+2"),
        &Bounds {
            shown_within: WAIT,
            ..now()
        },
    );
    // A real wait for the word, the search's own, which the held helper
    // outlasts: the bound the code keeps, held by its cause (§5d rule 45).
    let waited = answerer.ask(
        &question("4+4"),
        &Bounds {
            came: Instant::now(),
            answer_within: answers::WAIT,
            shown_within: answers::WAIT * 2,
        },
    );
    let kept = answerer.is_running();
    // Still starting: not idle, so no idle time ends it.
    let idle = answerer.idle_until();
    let before = Instant::now();
    released(&release(pipe))?;
    let next = answerer.ask(&question("3+3"), &now());
    // Came before the release, with no time to be asked once its helper
    // was ready: the helper answers it at once, so only the bound keeps
    // its answer from being shown.
    let outdated = answerer.ask(
        &question("5+5"),
        &Bounds {
            came: before,
            answer_within: answers::WAIT,
            shown_within: answers::WAIT,
        },
    );
    if !matches!(unwaited, Err(Failure::Starting))
        || !matches!(waited, Err(Failure::Starting))
        || !kept
        || idle.is_some()
        || next.as_ref().ok() != Some(&Answer::Value("6".to_owned()))
        || !matches!(outdated, Err(Failure::Starting))
    {
        return Err(format!(
            "answered {unwaited:?}, {waited:?} (kept: {kept}, idle until {idle:?}), then \
             {next:?}, then {outdated:?}"
        )
        .into());
    }
    // Still the helper released: one started again would be held at its
    // start for good, its pipe's writer gone, and answer nothing.
    let after = answerer.ask(&question("6+6"), &now());
    if after.as_ref().ok() != Some(&Answer::Value("12".to_owned())) {
        return Err(format!("the kept helper, after the outdated question: {after:?}").into());
    }
    Ok(())
}

/// Verifies: R18.2. Technique: partition (a first message that is an
/// answer, not the helper's word that it is ready). Oracle: specification
/// (the channel's form: the word first; its breach, and the helper
/// ended).
fn a_first_word_that_is_no_readiness_ends_the_helper() -> Result<(), Failed> {
    let mut answerer = Answerer::new(linked(UNREADY));
    let asked = answerer.ask(&question("2+2"), &now());
    if !matches!(
        asked,
        Err(Failure::Helper(Helped::Breach {
            breach: answers::answer::Malformed::Unready,
            ..
        }))
    ) || answerer.is_running()
    {
        return Err(format!("an answer for the word: {asked:?}").into());
    }
    Ok(())
}

/// Verifies: R21.6 (a crashed provider). Technique: partition (a helper
/// that ends at its start, before it says it is ready). Oracle:
/// specification (its exit status, 4; no helper kept as starting: a start
/// that ended is no start).
fn a_helper_that_ends_at_its_start_is_said_and_not_kept() -> Result<(), Failed> {
    let mut answerer = Answerer::new(linked(GONE));
    let asked = answerer.ask(&question("2+2"), &now());
    if !matches!(
        &asked,
        Err(Failure::Helper(Helped::Ended { ending, .. })) if ending.0 == ChildStatus::Exited(4)
    ) || answerer.is_running()
    {
        return Err(format!("a helper ended at its start: {asked:?}").into());
    }
    Ok(())
}

/// Verifies: the answers helper kept between questions (the answerer's
/// `IDLE`): its idle end is `IDLE` after its last answer, and the Calculator's
/// rest -- asked when a wait for the next question passes -- keeps a helper
/// asked within it. Technique: state transition (a helper just asked;
/// rested). Oracle: specification (`Answerer::idle_until`, `Answerer::rest`).
fn a_helper_asked_within_its_idle_time_is_kept_by_a_rest() -> Result<(), Failed> {
    let mut answerer = Answerer::new(linked_helper());
    let asked = Instant::now();
    let four = answerer.ask(&question("2+2"), &now());
    let idle = answerer.idle_until();
    answerer.rest();
    let kept = answerer.is_running();
    if four.is_err() || !kept || idle.is_none_or(|until| until < asked + IDLE) {
        return Err(format!("{four:?}, idle until {idle:?}, kept {kept}").into());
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
    let within = answers::WAIT;
    let bounds = Bounds {
        answer_within: within,
        ..now()
    };
    let asked = silent.ask(&question("2+2"), &bounds);
    if !matches!(asked, Err(Failure::Helper(Helped::Deadline { within: left, .. })) if !left.is_zero() && left <= within)
        || silent.is_running()
    {
        return Err(format!("a silent helper: {asked:?}").into());
    }
    // The control: a helper that answers is answered within the same.
    let mut working = Answerer::new(linked_helper());
    let asked = working.ask(&question("2+2"), &now());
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
    let first = answerer.ask(&question("2+2"), &now());
    let second = answerer.ask(&question("3+3"), &now());
    let third = answerer.ask(&question("4+4"), &now());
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
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn a_helper_that_ended_between_questions_costs_none() -> Result<(), Failed> {
    let mut answerer = Answerer::new(linked(ENDS));
    let first = answerer.ask(&question("2+2"), &now());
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
    let second = answerer.ask(&question("3+3"), &now());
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
    let asked = answerer.ask(&question("2+2"), &now());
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
    let asked = answerer.ask(&question("2+2"), &now());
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
    let asked = answerer.ask(&question("2+2"), &now());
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

/// Verifies: R21.6. Technique: state transition (the helper's work, run on
/// a thread of the test's own process and a channel of its own, unconfined:
/// its word, a question and its answer, the Calculator's end closed).
/// Oracle: specification (the channel's form: the word that it is ready
/// first, before any question is read; the question answered; the work
/// ends once the other end is closed, and says so). The confined program's
/// own run of it is
/// [`the_program_answers_and_its_filter_ends_it_once_its_work_is_done`]'s.
fn the_helper_s_work_says_its_word_then_answers_until_its_channel_closes() -> Result<(), Failed> {
    let (ours, theirs) = channel();
    let theirs = Channel::of(theirs, FRAMED).map_err(|error| atomos_error::said(&error))?;
    let working = std::thread::spawn(move || atomos_calculator_answers::work_on(&theirs));
    readied(&ours)?;
    sendmsg(&ours, &question("2+3").bytes(), &[], SendFlags::NOSIGNAL)
        .map_err(|error| atomos_error::said(&error))?;
    let answered = received(&ours, WAIT).map(|answer| answers::answer::read(&answer));
    // The Calculator's end closed: the work reads the end, and returns.
    drop(ours);
    let ended = working.join().map_err(|_| "the helper's work panicked")?;
    if answered != Some(Ok(Answer::Value("5".to_owned()))) || !matches!(ended, Ended::Closed) {
        return Err(format!("answered {answered:?}, then {ended:?}").into());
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
    readied(&ours)?;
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
    let asked = answerer.ask(&question("2+2"), &now());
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
        readied(&ours)?;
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
    let first = answerer.ask(&question("2+2"), &now());
    let start = started.elapsed();
    assert!(first.is_ok(), "the first question: {first:?}");
    let mut times: Vec<Duration> = Vec::with_capacity(ROUNDS * questions.len());
    for _ in 0..ROUNDS {
        for (question, _) in &questions {
            let asked = std::time::Instant::now();
            let answer = answerer.ask(question, &now());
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
                let _ = answerer.ask(question, &now());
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

/// Verifies: R21.6. Technique: scenario (rounds of a helper started for a
/// question). Oracle: observation (measurement 0554).
///
/// What a first question costs, the helper started for it: in each round
/// the program itself, as the image lays it, started on a channel of the
/// test's own and asked `2+3` -- the time to its word that it is ready, to
/// its answer, and the processor time it had used by then, its own work,
/// which load does not lengthen --; its next question's time; and a fresh
/// [`Answerer`] asked `2+3` within the front's bounds ([`answers::WAIT`],
/// and [`answers::shown`] under the shell's deadline): how
/// many it answered, and how many it would have lost had the wait been
/// counted from the question, the start in it. `ATOMOS_ROUNDS` sets the
/// rounds, 200 by default. The machine's load is the reader's to set and
/// note beside the figures.
#[expect(
    clippy::print_stdout,
    reason = "the trial's figures, which the test harness shows with the trial, are no tool's output (CONTRIBUTING.md §6b)"
)]
#[expect(
    clippy::disallowed_methods,
    reason = "the measurement starts the helper by the launcher itself, as the one start of a helper does, to read its own processor time by its pidfd (decision 0350)"
)]
fn the_first_answer_of_a_helper_started_for_it_measured() {
    let rounds: usize = std::env::var("ATOMOS_ROUNDS")
        .ok()
        .and_then(|rounds| rounds.parse().ok())
        .unwrap_or(200);
    let environment = environment();
    let environment: Vec<&OsStr> = environment.iter().map(OsString::as_os_str).collect();
    // The shell's deadline (decision 0262 point 6), as the front reads it.
    let deadline = Duration::from_millis(u64::from(
        atomos_shell_model::provided::DEADLINE_MILLISECONDS,
    ));
    let (wait, shown) = (answers::WAIT, answers::shown(deadline));
    let mut readiness = Vec::with_capacity(rounds);
    let mut first = Vec::with_capacity(rounds);
    let mut work = Vec::with_capacity(rounds);
    let mut next = Vec::with_capacity(rounds);
    let mut asked = Vec::with_capacity(rounds);
    let mut failures: Vec<String> = Vec::new();
    for _ in 0..rounds {
        let (ours, theirs) = channel();
        let began = Instant::now();
        let mut helper = Helper::start(&Program {
            path: Path::new(PROGRAM),
            arguments: &[],
            descriptors: &[(theirs.as_fd(), 1)],
            environment: &environment,
        })
        .expect("the helper started");
        drop(theirs);
        readied(&ours).expect("its word that it is ready");
        readiness.push(began.elapsed());
        sendmsg(&ours, &question("2+3").bytes(), &[], SendFlags::NOSIGNAL).expect("asked");
        let reply = received(&ours, WAIT);
        first.push(began.elapsed());
        assert_eq!(reply, Some(Answer::Value("5".to_owned()).bytes()));
        work.push(processor_time(&helper));
        let again = Instant::now();
        sendmsg(
            &ours,
            &question("1 inch in cm").bytes(),
            &[],
            SendFlags::NOSIGNAL,
        )
        .expect("asked");
        let reply = received(&ours, WAIT);
        next.push(again.elapsed());
        assert_eq!(reply, Some(Answer::Value("2.54".to_owned()).bytes()));
        let _ = helper.end();
        let mut answerer = Answerer::new(PROGRAM);
        let came = Instant::now();
        let answer = answerer.ask(
            &question("2+3"),
            &Bounds {
                came,
                answer_within: wait,
                shown_within: shown,
            },
        );
        asked.push(came.elapsed());
        if answer.as_ref().ok() != Some(&Answer::Value("5".to_owned())) {
            failures.push(format!("{answer:?}"));
        }
    }
    let said = |name: &str, times: &[Duration]| {
        let all = in_nanoseconds(times);
        let at = |level: Level| time(all.quantile_rounded(level));
        println!(
            "{name}: least {:?}, p50 {:?}, p90 {:?}, p99 {:?}, the most {:?}",
            time(all.least_rounded()),
            at(Level::MEDIAN),
            at(Level::percent::<90>()),
            at(Level::percent::<99>()),
            time(all.most_rounded())
        );
    };
    println!("{rounds} rounds");
    said("started to its word that it is ready", &readiness);
    said("started to its first answer", &first);
    said("its processor time at its first answer", &work);
    said("its next question", &next);
    said(
        "a fresh answerer's first question, came to answered",
        &asked,
    );
    let past =
        |times: &[Duration], bound: Duration| times.iter().filter(|took| **took > bound).count();
    println!(
        "first answers past the front's wait counted from the question: {} started by hand, {} by a fresh answerer; past the shell's deadline: {} and {}",
        past(&first, wait),
        past(&asked, wait),
        past(&first, deadline),
        past(&asked, deadline)
    );
    println!(
        "a fresh answerer's first questions not answered within the front's bounds: {} {failures:?}",
        failures.len()
    );
}

/// The processor time `helper` has used: its own work, read by its parent
/// (§5d rule 45), the process named by its pidfd's entry in this
/// process's `fdinfo`.
fn processor_time(helper: &Helper) -> Duration {
    use std::os::fd::AsRawFd as _;
    let entry =
        std::fs::read_to_string(format!("/proc/self/fdinfo/{}", helper.pidfd().as_raw_fd()))
            .expect("the pidfd's entry");
    let pid = entry
        .lines()
        .find_map(|line| line.strip_prefix("Pid:"))
        .and_then(|pid| pid.trim().parse::<i32>().ok())
        .and_then(Pid::from_raw)
        .expect("the helper's process ID");
    let spent =
        atomos_syscall::time::clock_gettime(atomos_syscall::time::ClockId::ProcessCpuTime(pid))
            .expect("its processor time");
    Duration::new(
        u64::try_from(spent.tv_sec).expect("seconds no less than nought"),
        u32::try_from(spent.tv_nsec).expect("nanoseconds within a second"),
    )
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
