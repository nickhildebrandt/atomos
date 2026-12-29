// SPDX-License-Identifier: Apache-2.0

//! A helper confined as the desktop's helpers are, and what it can no
//! longer do (decision 0139, rules R22.52).
//!
//! The helper is this test binary itself, started as the probe: its `main`
//! takes its channel -- descriptor 0, a socket of the test's -- lays the
//! layers it is told, does what it is told, says what came of it on the
//! channel, and waits there until the test ends it, as a helper waits for
//! its parent. Each breaker runs an attack under the layer that refuses it
//! and, as its control, under every other layer but that one, where the
//! attack succeeds: the layer is what refuses it, not the probe.
//!
//! The probe's list of system calls is `tests/golden/probe/system-calls`,
//! the trace of its reference work: `ATOMOS_BLESS=1` writes it again from a
//! trace, and a call the work starts to make that the list does not hold
//! fails [`the_list_is_the_trace_of_the_work`] until it is.

mod common;

use std::ffi::{OsStr, OsString};
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd as _, BorrowedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use atomos_confinement::launch::{Ending, Helper, Program};
use atomos_confinement::layers::{
    self, Confinement, Limits, UNCONFINED, drop_capabilities, forbid_privileges, limit_resources,
    restrict_access, restrict_system_calls,
};
use atomos_confinement::system_calls::{AllowList, Entry};
use atomos_confinement::trace;
use atomos_statistics::{Level, Sample};
use atomos_syscall::process::ChildStatus;
use atomos_syscall::seccomp::SystemCall;
use atomos_syscall::thread::{self, CapabilitySet, CapabilitySets};
use atomos_syscall::time::{ClockId, clock_gettime};
use atomos_syscall_process::limit::Resource;
use atomos_syscall_process::process::{Pid, Signal};
use atomos_syscall_process::thread::{UnshareFlags, unshare};
use atomos_test_harness::{Failed, Threads, Trial};
use atomos_testkit::budget::held::{self, Count};
use atomos_testkit::budget::{Absolute, Statistic};
use atomos_testkit::golden::Judged;
use atomos_testkit::machine_code::{
    EXIT_OF_32_BITS, EXIT_OF_64_BITS, GETPID_OF_X32, program_of_32_bits, program_of_64_bits,
};
use atomos_testkit::port::Port;
use atomos_testkit::timeout::Timeout;

use common::this_binary;

/// The first argument that makes this binary the probe.
const PROBE: &str = "probe";

/// The first argument that makes this binary a probe's parent, which ends
/// without ending it.
const PARENT: &str = "parent";

/// The probe's list, compiled into it as a helper's is into the helper.
const LIST: &str = include_str!("golden/probe/system-calls");

/// The probe's list's file, which a blessed run writes.
const LIST_FILE: &str = "tests/golden/probe/system-calls";

/// The probe's limits: the archive reader's (roadmap M12.26) -- a decoder's
/// gibibyte and a margin, no file grown, eight descriptors -- and two
/// seconds of processor time, ten times what its slowest work takes.
const LIMITS: Limits = Limits {
    address_space: (1 << 30) + (256 << 20),
    file_size: 0,
    descriptors: 8,
    processor_seconds: 2,
};

/// The bytes the reference work is handed.
const REQUEST: usize = 4096;

/// The start budget of a helper's layers, in nanoseconds: desktop-quality
/// SE-3's 3 ms at the 95th percentile (measurement 0128), held in the gate
/// to the processor time of the start, and measured on the wall clock
/// where the machine has room.
const BUDGET_NANOSECONDS: u64 = 3_000_000;

/// The start's absolute budget, judged as every absolute budget is
/// (`atomos_testkit::budget`, §5d rule 45): SE-3's 95th percentile of forty
/// starts alone on their core, of 120 at the most, and strictly on a
/// machine reserved for the budgets.
const START: Absolute = Absolute {
    test: "the_layers_take_within_the_start_budget_of_processor_time",
    what: "the start",
    limit: std::time::Duration::from_nanos(BUDGET_NANOSECONDS),
    statistic: Statistic::Percentile(95),
    count: Count {
        alone: 40,
        most: 120,
    },
};

/// A trial: its function, which fails with why.
type Check = fn() -> Result<(), Failed>;

/// The trials, each named for the function it runs.
const CHECKS: [(&str, Check); 23] = [
    (
        "a_confined_helper_does_its_work_with_the_calls_its_list_allows",
        a_confined_helper_does_its_work_with_the_calls_its_list_allows,
    ),
    ("the_list_is_the_trace_of_the_work", the_list_is_the_trace_of_the_work),
    (
        "landlock_refuses_a_path_and_without_it_the_path_opens",
        landlock_refuses_a_path_and_without_it_the_path_opens,
    ),
    (
        "a_kernel_without_landlock_is_refused_by_the_layer_and_confines_nothing_less",
        a_kernel_without_landlock_is_refused_by_the_layer_and_confines_nothing_less,
    ),
    (
        "landlock_refuses_a_descriptor_of_the_parent_s_and_without_it_it_opens",
        landlock_refuses_a_descriptor_of_the_parent_s_and_without_it_it_opens,
    ),
    (
        "landlock_refuses_a_tcp_connection_and_without_it_it_is_made",
        landlock_refuses_a_tcp_connection_and_without_it_it_is_made,
    ),
    (
        "landlock_refuses_an_abstract_socket_outside_and_without_it_it_connects",
        landlock_refuses_an_abstract_socket_outside_and_without_it_it_connects,
    ),
    (
        "landlock_refuses_to_signal_the_parent_and_without_it_the_signal_goes",
        landlock_refuses_to_signal_the_parent_and_without_it_the_signal_goes,
    ),
    (
        "landlock_refuses_to_execute_and_without_it_the_program_runs",
        landlock_refuses_to_execute_and_without_it_the_program_runs,
    ),
    (
        "the_filter_ends_the_helper_at_a_call_off_its_list_and_without_it_the_call_runs",
        the_filter_ends_the_helper_at_a_call_off_its_list_and_without_it_the_call_runs,
    ),
    (
        "the_filter_lets_a_thread_be_made_and_ends_the_helper_at_a_process_and_without_it_the_process_runs",
        the_filter_lets_a_thread_be_made_and_ends_the_helper_at_a_process_and_without_it_the_process_runs,
    ),
    (
        "the_limits_end_a_write_refuse_memory_and_descriptors_and_without_them_all_succeed",
        the_limits_end_a_write_refuse_memory_and_descriptors_and_without_them_all_succeed,
    ),
    (
        "the_filter_ends_a_program_at_an_x32_call_or_another_architecture_s_and_runs_its_own",
        the_filter_ends_a_program_at_an_x32_call_or_another_architecture_s_and_runs_its_own,
    ),
    (
        "an_undumpable_helper_s_memory_and_environment_are_closed_to_its_user_and_open_without_it",
        an_undumpable_helper_s_memory_and_environment_are_closed_to_its_user_and_open_without_it,
    ),
    (
        "a_helper_outlives_the_thread_that_asked_for_it_and_ends_with_its_parent_and_without_the_signal_lives_on",
        a_helper_outlives_the_thread_that_asked_for_it_and_ends_with_its_parent_and_without_the_signal_lives_on,
    ),
    (
        "a_helper_that_computes_ends_at_its_processor_time_and_without_the_limit_goes_on",
        a_helper_that_computes_ends_at_its_processor_time_and_without_the_limit_goes_on,
    ),
    (
        "a_helper_that_cannot_confine_itself_ends_and_never_works_unconfined",
        a_helper_that_cannot_confine_itself_ends_and_never_works_unconfined,
    ),
    (
        "a_confined_helper_has_no_new_privileges_and_no_dump",
        a_confined_helper_has_no_new_privileges_and_no_dump,
    ),
    (
        "a_capability_held_inheritable_alone_is_dropped_and_without_the_layer_it_is_kept",
        a_capability_held_inheritable_alone_is_dropped_and_without_the_layer_it_is_kept,
    ),
    (
        "a_helper_holds_the_descriptors_it_is_given_and_no_other",
        a_helper_holds_the_descriptors_it_is_given_and_no_other,
    ),
    ("a_tracer_that_cannot_trace_says_why", a_tracer_that_cannot_trace_says_why),
    (
        "a_trace_a_process_outlives_its_helper_in_is_refused",
        a_trace_a_process_outlives_its_helper_in_is_refused,
    ),
    (
        "the_layers_are_laid_in_their_order_and_nothing_in_the_start_waits",
        the_layers_are_laid_in_their_order_and_nothing_in_the_start_waits,
    ),
];

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    if arguments.get(1).map(String::as_str) == Some(PROBE) {
        probe(&arguments[2..]);
    }
    if arguments.get(1).map(String::as_str) == Some(PARENT) {
        parent(&arguments[2..]);
    }
    let mut tests: Vec<Trial> = CHECKS
        .into_iter()
        .map(|(name, check)| Trial::test(name, check))
        .collect();
    // A performance budget, judged in every build but the one measured for
    // coverage, whose counters are processor time of their own (§5d rule
    // 45).
    tests.push(atomos_testkit::budget::trial(
        "the_layers_take_within_the_start_budget_of_processor_time",
        the_layers_take_within_the_start_budget_of_processor_time,
    ));
    tests.push(
        // A measurement, run by hand: "a measurement: run it with
        // --ignored when the layers or the kernel change" (measurement 0128).
        Trial::test("the_start_budget_measured", || {
            the_start_budget_measured();
            Ok(())
        })
        .with_ignored_flag(true),
    );
    atomos_test_harness::main(Threads::Asked, |_| tests)
}

// ---------------------------------------------------------------------------
// The probe: a helper, in this binary.
// ---------------------------------------------------------------------------

/// The probe's work: `arguments` are the layers -- `all`, `traced` (all of
/// them, the list every call), `none`, `threaded` (all of them, by a probe
/// with a second thread), or some of `limits`, `privileges`,
/// `landlock-absent` (a kernel without Landlock, by a filter), `access`,
/// `calls` and `executing` (the list and what a program it executes needs)
/// -- what to do, and what that needs. Never returns: it waits on its
/// channel until it is ended.
fn probe(arguments: &[String]) -> ! {
    // The channel first, while a descriptor may still be copied.
    let channel = std::io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map(UnixStream::from);
    let Ok(mut channel) = channel else {
        std::process::exit(90)
    };
    let layers = arguments.first().map_or("none", String::as_str);
    // The start's span, from the processor time read here to the first
    // word: its parent reads the same clock once the word is said, which
    // the filter keeps the probe from reading itself -- and once the probe
    // has left its processor for its wait, which its count of the switches
    // it made says, read here first.
    let (Some(switched), Some(processor)) = (switches(None), processor_time(None)) else {
        std::process::exit(91)
    };
    let started = Instant::now();
    if arguments.get(1).map(String::as_str) == Some("budget") {
        intrude(arguments.get(2).map_or("", String::as_str), processor);
    }
    let laid = lay(layers);
    let took = started.elapsed();
    let said = match laid {
        // Its capabilities, as the layers left them: asked apart from the
        // attacks, which ask for nothing of them.
        Ok(()) if arguments.get(1).map(String::as_str) == Some("capabilities") => {
            capabilities_said()
        }
        Ok(()) => attack(
            &mut channel,
            &arguments[1..],
            (processor, took.as_nanos(), switched),
        ),
        Err(error) => format!("layer {}", atomos_error::said(&error)),
    };
    let _ = channel.write_all(format!("{said}\n").as_bytes());
    // A helper waits for its parent's end of it.
    loop {
        if matches!(channel.read(&mut [0; 1]), Ok(0) | Err(_)) {
            std::process::exit(0);
        }
    }
}

/// A parent of a probe, in a process of its own: the probe started with
/// `layers` and its budget's work, its first word read, its process ID
/// and its word said on standard output, and this process ended at once
/// -- its helper neither ended nor waited for, as a parent that crashed
/// leaves it. The probe holds this end of its channel too, as its
/// descriptor 3, so that no end of file tells it its parent ended: only
/// the parent-death signal can.
#[expect(
    clippy::disallowed_methods,
    reason = "the test's helper answers its parent on standard output, a channel no person reads (CONTRIBUTING.md §6b)"
)]
fn parent(layers: &[String]) -> ! {
    use std::io::BufRead as _;
    let layers = layers.first().map_or("none", String::as_str);
    let (ours, theirs) = UnixStream::pair().expect("a channel");
    let binary = this_binary();
    let arguments = [OsStr::new(PROBE), OsStr::new(layers), OsStr::new("budget")];
    let environment = environment();
    let environment: Vec<&OsStr> = environment.iter().map(OsString::as_os_str).collect();
    let helper = Helper::start(&Program {
        path: &binary,
        arguments: &arguments,
        descriptors: &[(theirs.as_fd(), 0), (ours.as_fd(), 3)],
        environment: &environment,
    })
    .unwrap_or_else(|error| panic!("the probe: {}", atomos_error::said(&error)));
    drop(theirs);
    // Its first word, read by a thread of its own and waited for within
    // the strictest timeout; nothing said is said as nothing.
    let reading = ours.try_clone().expect("a copy");
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let _ = std::io::BufReader::new(&reading).read_line(&mut line);
        let _ = sender.send(line);
    });
    let said = atomos_testkit::waited::received(&receiver, Timeout::Answer).unwrap_or_default();
    let process = process_of(&helper);
    let _ = write!(std::io::stdout().lock(), "{process} {said}");
    std::process::exit(0)
}

/// The processor time of the process `pid` -- the probe's own where `None`
/// -- in nanoseconds, on the scheduler's exact clock: the probe's one
/// thread's, as `confine` refuses a probe with another.
fn processor_time(pid: Option<Pid>) -> Option<u128> {
    let pid = pid.or_else(|| atomos_syscall::process::getpid().ok())?;
    let time = clock_gettime(ClockId::ProcessCpuTime(pid)).ok()?;
    let seconds = u128::try_from(time.tv_sec).ok()?;
    let nanoseconds = u128::try_from(time.tv_nsec).ok()?;
    Some(seconds * 1_000_000_000 + nanoseconds)
}

/// The switches the process `pid` -- the probe's own where `None` -- made
/// by its own call, to wait: `voluntary_ctxt_switches` of its
/// `/proc/<pid>/status`. The kernel counts a switch once it has taken the
/// thread off its processor and counted its processor time up to it
/// (`__schedule`: the dequeue's `update_curr`, then the count), so a count
/// that moved says the clock holds what the thread ran before it -- which
/// the clock of a thread still running, read by another process, does not
/// (it is brought up to date only by its own reading).
fn switches(pid: Option<Pid>) -> Option<u64> {
    let path = pid.map_or_else(
        || "/proc/self/status".to_owned(),
        |pid| format!("/proc/{}/status", pid.as_raw_nonzero()),
    );
    std::fs::read_to_string(path)
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("voluntary_ctxt_switches:"))
        .and_then(|count| count.trim().parse().ok())
}

/// What a breaker of the start's budget lays into the start, after its
/// processor time was read at `processor` and before the layers: `slept`,
/// a wait on a timer; `spun`, work until twice the budget of processor
/// time is used; anything else, nothing.
fn intrude(breaker: &str, processor: u128) {
    match breaker {
        // A wait that is the breaker's subject: its length does not count.
        "slept" => {
            #[expect(
                clippy::disallowed_methods,
                reason = "the breaker's subject: a wait on a timer laid into the start's span, which \
                          the trace is to find by its call, clock_nanosleep; a wait on an event would \
                          be another call, and no breaker of this mechanism"
            )]
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        "spun" => {
            while processor_time(None)
                .is_some_and(|now| now < processor + 2 * u128::from(BUDGET_NANOSECONDS))
            {
            }
        }
        _ => {}
    }
}

/// The layers named, laid in their order.
fn lay(layers: &str) -> Result<(), layers::Error> {
    match layers {
        "all" => {
            let list = AllowList::read(LIST).unwrap_or_else(|_| AllowList::of([]));
            layers::confine(&Confinement {
                limits: LIMITS,
                system_calls: &list,
                beneath: &[],
            });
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
        "threaded" => {
            // A thread that outlives the call: a helper that started one
            // before it confined itself, which `confine` ends.
            let (_keep, kept) = std::sync::mpsc::channel::<()>();
            std::thread::spawn(move || kept.recv());
            layers::confine(&Confinement {
                limits: LIMITS,
                system_calls: &AllowList::of([]),
                beneath: &[],
            });
            Ok(())
        }
        some => {
            let named: Vec<&str> = some.split(',').collect();
            if named.contains(&"inheritable") {
                // One capability held, and inheritable alone: the root of a
                // user namespace of its own, its other sets emptied.
                unshare(UnshareFlags::NEWUSER).map_err(layers::Error::Capabilities)?;
                thread::set_capabilities(CapabilitySets {
                    effective: CapabilitySet::empty(),
                    permitted: CapabilitySet::empty(),
                    inheritable: CapabilitySet::NET_RAW,
                })
                .map_err(layers::Error::Capabilities)?;
            }
            if named.contains(&"limits") {
                limit_resources(&LIMITS)?;
            }
            if named.contains(&"capabilities") {
                drop_capabilities()?;
            }
            if named.contains(&"privileges") {
                forbid_privileges()?;
            }
            // A kernel built without Landlock, as an older one is: its one
            // call answered `ENOSYS`, every other call let run. Laid after
            // `no_new_privs`, which a filter of an unprivileged process
            // needs, and before the domain.
            if named.contains(&"landlock-absent") {
                atomos_syscall::seccomp::seccomp_set_mode_filter(&without_landlock())
                    .map_err(layers::Error::Filter)?;
            }
            if named.contains(&"access") {
                restrict_access(&[])?;
            }
            if named.contains(&"calls") {
                let list = AllowList::read(LIST).unwrap_or_else(|_| AllowList::of([]));
                restrict_system_calls(&list)?;
            }
            if named.contains(&"threads") {
                restrict_system_calls(&threading())?;
            }
            // Laid by the call under the layer: a list that holds `execve`
            // is one `restrict_system_calls` refuses.
            if named.contains(&"executing") {
                atomos_syscall::seccomp::seccomp_set_mode_filter(&executing().filter())
                    .map_err(layers::Error::Filter)?;
            }
            Ok(())
        }
    }
}

/// A filter that answers `landlock_create_ruleset` as a kernel without
/// Landlock does, `ENOSYS`, and lets every other call run.
fn without_landlock() -> [atomos_syscall::seccomp::Instruction; 4] {
    use atomos_syscall::seccomp::{Action, Instruction};
    let landlock: SystemCall = "landlock_create_ruleset".parse().expect("a call of x86-64");
    [
        Instruction::load_system_call(),
        Instruction::jump_if_equal(landlock.number(), 0, 1),
        Instruction::give(Action::Unsupported),
        Instruction::give(Action::Allow),
    ]
}

/// The probe's list, and what executing a program needs: the standard
/// library's own calls before it executes, and the program's one call to
/// end -- never a list a helper may install (`execve` is refused on every
/// one), made here to see the filter judge another program's calls.
fn executing() -> AllowList {
    let list = AllowList::read(LIST).unwrap_or_else(|_| AllowList::of([]));
    let more = ["execve", "rt_sigprocmask", "rt_sigaction", "exit"]
        .into_iter()
        .filter_map(|name| name.parse().ok())
        .map(|call| Entry { call, reason: None });
    AllowList::of(list.entries().iter().cloned().chain(more))
}

/// The probe's list, and what a thread of the standard library's needs:
/// `clone`, which the filter lets run as a thread alone, the thread's
/// stack and its guard, its signal mask and stack for signals, the C
/// library's bookkeeping of it, the wait to join it and its end.
fn threading() -> AllowList {
    let list = AllowList::read(LIST).unwrap_or_else(|_| AllowList::of([]));
    // The calls the trace of a thread made by the standard library shows
    // (the decode helper's list, decision 0247): its stack mapped and
    // guarded, its signals' stack and mask, its affinity and ID read, its
    // robust futex list and restartable sequences registered, and its end.
    let more = [
        "clone",
        "exit",
        "futex",
        "gettid",
        "madvise",
        "mmap",
        "mprotect",
        "munmap",
        "rseq",
        "rt_sigaction",
        "rt_sigprocmask",
        "sched_getaffinity",
        "set_robust_list",
        "sigaltstack",
    ]
    .into_iter()
    .map(|name| Entry {
        call: name.parse().expect("a call Linux names"),
        reason: None,
    });
    AllowList::of(list.entries().iter().cloned().chain(more))
}

/// What came of an outcome, as the probe says it: `ok` and what it read,
/// or `refused` and the error number.
fn outcome(result: std::io::Result<String>) -> String {
    match result {
        Ok(read) => format!("ok{read}"),
        Err(error) => format!("refused {}", error.raw_os_error().unwrap_or(-1)),
    }
}

/// The attack named in `arguments`, made; what came of it. `start` is the
/// processor time read at the start's span, the nanoseconds the layers
/// took on the wall clock and the switches made before the span, which
/// `budget` says.
#[expect(
    clippy::disallowed_methods,
    reason = "the test's helper answers its parent on standard output, a channel no person reads (CONTRIBUTING.md §6b)"
)]
fn attack(channel: &mut UnixStream, arguments: &[String], start: (u128, u128, u64)) -> String {
    let argument = |at: usize| arguments.get(at).map_or("", String::as_str);
    // Asked by the attacks that need it alone: the work makes no call it
    // does not need.
    let parent = std::os::unix::process::parent_id;
    match argument(0) {
        "work" => outcome(work(channel)),
        "budget" => format!("ok {} {} {}", start.0, start.1, start.2),
        "open" => outcome(std::fs::File::open("/etc/hostname").map(|_| String::new())),
        "descriptor" => outcome(
            std::fs::File::open(format!("/proc/{}/fd/{}", parent(), argument(1)))
                .map(|_| String::new()),
        ),
        "connect" => outcome(
            std::net::TcpStream::connect(("127.0.0.1", argument(1).parse().unwrap_or(0)))
                .map(|_| String::new()),
        ),
        "abstract" => {
            use std::os::linux::net::SocketAddrExt as _;
            outcome(
                std::os::unix::net::SocketAddr::from_abstract_name(argument(1))
                    .and_then(|address| UnixStream::connect_addr(&address))
                    .map(|_| String::new()),
            )
        }
        "signal" => outcome(
            atomos_syscall_process::process::Pid::from_child(parent())
                .ok_or_else(|| std::io::Error::from_raw_os_error(3))
                .and_then(|pid| {
                    atomos_syscall_process::process::kill_process(pid, Signal::CONT)
                        .map_err(std::io::Error::from)
                })
                .map(|()| String::new()),
        ),
        "execute" => outcome(Err(atomos_testkit::run::command("/bin/true").exec())),
        // A thread of the probe's, which says a word back to it.
        "thread" => outcome(
            std::thread::Builder::new()
                .spawn(|| String::from("7"))
                .and_then(|thread| {
                    thread
                        .join()
                        .map_err(|_| std::io::Error::other("the thread panicked"))
                }),
        ),
        // A process of the probe's: the C library's `posix_spawn`, a clone
        // of the process that shares its memory until it executes.
        "process" => outcome(
            atomos_testkit::run::command("/bin/true")
                .spawn()
                .map(|_| String::new()),
        ),
        // A program of the test's, executed in the probe's place.
        "run" => outcome(Err(atomos_testkit::run::command(argument(1)).exec())),
        // Processor time used until `argument(1)` seconds of it are, on
        // the clock the kernel checks the probe's limit against: its
        // profiling clock, which the tick charges. The scheduler's exact
        // count, which /proc/self/stat says, ran ahead of it on a loaded
        // machine, and the probe outran a limit of two seconds by it to
        // three (measurement 0163: a waker that runs across each tick
        // leaves a spinner charged nothing).
        "spin" => {
            let seconds: i64 = argument(1).parse().unwrap_or(0);
            loop {
                match clock_gettime(ClockId::ProcessProfiling) {
                    Ok(used) if used.tv_sec >= seconds => break "ok".to_owned(),
                    Ok(_) => {}
                    Err(errno) => {
                        break format!("the profiling clock: {}", atomos_error::said(&errno));
                    }
                }
            }
        }
        "write" => outcome(
            std::io::stdout()
                .write_all(b"written")
                .and_then(|()| std::io::stdout().flush())
                .map(|()| String::new()),
        ),
        "grow" => outcome(
            Vec::<u8>::new()
                .try_reserve_exact(2 << 30)
                .map(|()| String::new())
                .map_err(|_| std::io::Error::from_raw_os_error(12)),
        ),
        "files" => {
            let mut copies = Vec::new();
            let refused = loop {
                match atomos_syscall::io::dup(&*channel) {
                    Ok(copy) => copies.push(copy),
                    Err(error) => break error,
                }
                if copies.len() > 64 {
                    break atomos_syscall_process::Errno::INVAL;
                }
            };
            format!("ok {} {}", copies.len(), refused.raw_os_error())
        }
        "privileges" => format!(
            "ok {} {} {:?}",
            atomos_syscall::thread::no_new_privs().unwrap_or(false),
            atomos_syscall::process::dumpable().unwrap_or(true),
            atomos_syscall_process::limit::getrlimit(Resource::Core).map(|limit| limit.maximum),
        ),
        "table" => outcome(std::fs::read_dir("/proc/self/fd").map(|entries| {
            let mut numbers: Vec<u32> = entries
                .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
                .collect();
            numbers.sort_unstable();
            let words: Vec<String> = numbers.iter().map(u32::to_string).collect();
            format!(" {}", words.join(" "))
        })),
        other => format!("unknown attack {other:?}"),
    }
}

/// The probe's capabilities, as it says them when asked for
/// `capabilities`: its effective, permitted and inheritable sets, each by
/// its bits.
fn capabilities_said() -> String {
    match thread::capabilities() {
        Ok(held) => format!(
            "ok {} {} {}",
            held.effective.bits(),
            held.permitted.bits(),
            held.inheritable.bits()
        ),
        Err(error) => format!("unread {}", atomos_error::said(&error)),
    }
}

/// The reference work, a reader's in small: a request read whole, a
/// buffer the size of a decoder's window made and filled, an answer
/// written.
fn work(channel: &mut UnixStream) -> std::io::Result<String> {
    let mut request = vec![0_u8; REQUEST];
    channel.read_exact(&mut request)?;
    let mut window = vec![0_u8; 8 << 20];
    for (at, byte) in window.iter_mut().enumerate() {
        *byte = request[at % REQUEST];
    }
    let sum = window.iter().fold(0_u64, |sum, &byte| {
        sum.wrapping_mul(31).wrapping_add(u64::from(byte))
    });
    Ok(format!(" {sum}"))
}

// ---------------------------------------------------------------------------
// The test's side.
// ---------------------------------------------------------------------------

/// The probe's environment: nothing of the test's but where a measurement
/// of coverage counts it, so that a probe's lines are counted as the
/// test's are (LLVM's continuous mode, `ci/run-all.sh`).
fn environment() -> Vec<OsString> {
    std::env::var_os("LLVM_PROFILE_FILE")
        .map(|file| {
            let mut variable = OsString::from("LLVM_PROFILE_FILE=");
            variable.push(file);
            variable
        })
        .into_iter()
        .collect()
}

/// A probe started with `layers` and `attack`, its channel the test's, and
/// `descriptors` beside it.
struct Probe {
    helper: Helper,
    channel: UnixStream,
}

impl Probe {
    /// The probe started.
    fn start(arguments: &[&str], descriptors: &[(BorrowedFd<'_>, RawFd)]) -> Self {
        let (channel, theirs) = UnixStream::pair().expect("a channel");
        let binary = this_binary();
        let mut all: Vec<&OsStr> = vec![OsStr::new(PROBE)];
        all.extend(arguments.iter().map(OsStr::new));
        let mut given = vec![(theirs.as_fd(), 0)];
        given.extend_from_slice(descriptors);
        let environment = environment();
        let environment: Vec<&OsStr> = environment.iter().map(OsString::as_os_str).collect();
        let helper = Helper::start(&Program {
            path: &binary,
            arguments: &all,
            descriptors: &given,
            environment: &environment,
        })
        .unwrap_or_else(|error| panic!("the probe: {}", atomos_error::said(&error)));
        Self { helper, channel }
    }

    /// What it said, within the strictest timeout: `None` where it ended
    /// without a word.
    fn said(&mut self) -> Option<String> {
        said(&self.channel, &mut self.helper)
    }

    /// How it ended: by itself within the strictest timeout, or by the
    /// test's `SIGKILL`.
    fn ended(mut self) -> ChildStatus {
        let ended = self.helper.wait_within(Timeout::Answer.duration());
        match ended {
            Ok(Some(status)) => status,
            Ok(None) => self.helper.end().expect("ended"),
            Err(error) => panic!("the probe: {}", atomos_error::said(&error)),
        }
    }
}

/// What `helper` said on `channel`, its first line, within the strictest
/// timeout: `None` where it ended without a word. One that says nothing
/// in time is ended, and the test with it.
fn said(channel: &UnixStream, helper: &mut Helper) -> Option<String> {
    let mut channel = channel.try_clone().expect("a copy");
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut line = Vec::new();
        let mut byte = [0_u8; 1];
        while matches!(channel.read(&mut byte), Ok(1)) && byte[0] != b'\n' {
            line.push(byte[0]);
        }
        let _ =
            sender.send((!line.is_empty()).then(|| String::from_utf8_lossy(&line).into_owned()));
    });
    let Ok(said) = atomos_testkit::waited::received(&receiver, Timeout::Answer) else {
        let ended = helper.end();
        panic!(
            "the probe said nothing within {:?}: {ended:?}",
            Timeout::Answer.duration()
        )
    };
    said
}

/// The probe run with `arguments` to its end: what it said, how it ended.
fn run(
    arguments: &[&str],
    descriptors: &[(BorrowedFd<'_>, RawFd)],
) -> (Option<String>, ChildStatus) {
    let mut probe = Probe::start(arguments, descriptors);
    let said = probe.said();
    probe.helper.end().expect("ended");
    (said, probe.ended())
}

/// A breaker's two runs: `attack` under `layers`, where it is refused as
/// `refused` says, and under `control`, where it succeeds.
fn breaker(attack: &[&str], layers: &str, refused: &str, control: &str) -> Result<(), Failed> {
    let mut arguments = vec![layers];
    arguments.extend_from_slice(attack);
    let (said, _) = run(&arguments, &[]);
    if said.as_deref() != Some(refused) {
        return Err(format!("{attack:?} under {layers}: {said:?}, not {refused:?}").into());
    }
    arguments[0] = control;
    let (said, _) = run(&arguments, &[]);
    if said.as_deref() != Some("ok") {
        return Err(format!("{attack:?} under the control {control}: {said:?}, not \"ok\"").into());
    }
    Ok(())
}

/// The error number of `EACCES`, as the probe says a refusal.
fn refused(number: i32) -> String {
    format!("refused {number}")
}

/// `EACCES`.
const EACCES: i32 = 13;
/// `EPERM`.
const EPERM: i32 = 1;

/// Verifies: REQ-PERM-122. Technique: scenario.
/// Oracle: observation (the confined helper's answer, and its end by the test's `SIGKILL`).
fn a_confined_helper_does_its_work_with_the_calls_its_list_allows() -> Result<(), Failed> {
    let mut probe = Probe::start(&["all", "work"], &[]);
    let request: Vec<u8> = (0..REQUEST)
        .map(|at| u8::try_from(at % 251).unwrap_or(0))
        .collect();
    probe.channel.write_all(&request).expect("the request");
    let said = probe.said();
    let mut expected = 0_u64;
    for at in 0..(8 << 20) {
        expected = expected
            .wrapping_mul(31)
            .wrapping_add(u64::from(request[at % REQUEST]));
    }
    if said != Some(format!("ok {expected}")) {
        // A helper that said nothing ended without a word: how it ended --
        // a signal of its limits or its filter, or an exit of the probe's
        // own -- is the cause, said with it rather than guessed later.
        return Err(format!(
            "the work said {said:?}, and the helper ended as {:?}",
            probe.ended()
        )
        .into());
    }
    // It waits for its end, and is ended by the test, not by its filter.
    let ended = probe
        .helper
        .wait_within(std::time::Duration::ZERO)
        .expect("waited");
    if ended.is_some() {
        return Err(format!("the helper ended by itself: {ended:?}").into());
    }
    match probe.helper.end().expect("ended") {
        ChildStatus::Killed(Signal::KILL) => Ok(()),
        other => Err(format!("ended as {other:?}").into()),
    }
}

fn the_list_is_the_trace_of_the_work() -> Result<(), Failed> {
    let (channel, theirs) = UnixStream::pair().expect("a channel");
    let binary = this_binary();
    let arguments = [OsStr::new(PROBE), OsStr::new("traced"), OsStr::new("work")];
    let environment = environment();
    let environment: Vec<&OsStr> = environment.iter().map(OsString::as_os_str).collect();
    let mut traced = trace::traced(&Program {
        path: &binary,
        arguments: &arguments,
        descriptors: &[(theirs.as_fd(), 0)],
        environment: &environment,
    })
    .map_err(|error| atomos_error::said(&error))?;
    drop(theirs);
    let mut channel = channel;
    channel.write_all(&[7; REQUEST]).expect("the request");
    let mut said = [0_u8; 3];
    channel.read_exact(&mut said).expect("its answer");
    if &said != b"ok " {
        return Err(format!("the traced work said {said:?}").into());
    }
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
    // The list compiled into the probe, whose margin the list made again
    // from the trace keeps.
    let list = AllowList::read(LIST).map_err(|error| atomos_error::said(&error))?;
    // The list file held to the trace: alike where it holds the same calls,
    // however it is written.
    atomos_testkit::golden::held_by(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(LIST_FILE),
        list.regenerated(&after).to_string(),
        |golden| {
            let golden = AllowList::read(std::str::from_utf8(golden).ok()?).ok()?;
            let comparison = golden.compared(&after);
            Some(if comparison.agrees() {
                Judged::Alike("the same calls, written otherwise".to_owned())
            } else {
                Judged::Differs(format!(
                    "the probe's work made calls its list does not hold: {:?}; and the list \
                     holds calls it no longer made: {:?}",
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

/// Verifies: REQ-PERM-123. Technique: fault injection, a kernel without
/// Landlock, as one built without it answers its call (`ENOSYS`, by a
/// filter in the probe alone). Oracle: the layer's refusal as the probe
/// says it, with a control on this kernel.
fn a_kernel_without_landlock_is_refused_by_the_layer_and_confines_nothing_less()
-> Result<(), Failed> {
    let (said, _) = run(&["privileges,landlock-absent,access", "open"], &[]);
    let expected = "layer the kernel has no Landlock to confine by";
    if !said
        .as_deref()
        .is_some_and(|said| said.starts_with(expected))
    {
        return Err(format!("a kernel without Landlock: {said:?}, not {expected:?}").into());
    }
    // The control: this kernel's Landlock, which refuses the path.
    let (said, _) = run(&["privileges,access", "open"], &[]);
    if said.as_deref() != Some(refused(EACCES).as_str()) {
        return Err(format!("the control said {said:?}").into());
    }
    Ok(())
}

/// Verifies: REQ-PERM-122. Technique: partition.
/// Oracle: observation (the kernel's answer, with a control without the layer).
fn landlock_refuses_a_path_and_without_it_the_path_opens() -> Result<(), Failed> {
    breaker(
        &["open"],
        "privileges,access",
        &refused(EACCES),
        "limits,privileges",
    )
}

/// Verifies: REQ-PERM-122. Technique: partition.
/// Oracle: observation (the kernel's answer, with a control without the layer).
fn landlock_refuses_a_descriptor_of_the_parent_s_and_without_it_it_opens() -> Result<(), Failed> {
    use std::os::fd::AsRawFd as _;
    let directory = tempfile::tempdir().expect("a directory");
    let file = std::fs::File::create(directory.path().join("the parent's")).expect("made");
    let number = file.as_raw_fd().to_string();
    breaker(
        &["descriptor", &number],
        "privileges,access",
        &refused(EACCES),
        "limits,privileges",
    )
}

/// Verifies: REQ-PERM-122. Technique: partition.
/// Oracle: observation (the kernel's answer, with a control without the layer).
fn landlock_refuses_a_tcp_connection_and_without_it_it_is_made() -> Result<(), Failed> {
    // Bound by the test and held while the probe connects: the kernel's
    // port, the test's alone (§5d rule 37).
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bound");
    let bound = Port::of_listener(&listener).expect("its port");
    let port = bound.number().to_string();
    let broken = breaker(
        &["connect", &port],
        "privileges,access",
        &refused(EACCES),
        "limits,privileges",
    );
    drop(listener);
    broken
}

/// Verifies: REQ-PERM-122. Technique: partition.
/// Oracle: observation (the kernel's answer, with a control without the layer).
fn landlock_refuses_an_abstract_socket_outside_and_without_it_it_connects() -> Result<(), Failed> {
    use std::os::linux::net::SocketAddrExt as _;
    let name = format!("atomos-confinement-{}", std::process::id());
    let address = std::os::unix::net::SocketAddr::from_abstract_name(&name).expect("a name");
    let listener = std::os::unix::net::UnixListener::bind_addr(&address).expect("bound");
    let result = breaker(
        &["abstract", &name],
        "privileges,access",
        &refused(EPERM),
        "limits,privileges",
    );
    drop(listener);
    result
}

/// Verifies: REQ-PERM-122. Technique: partition.
/// Oracle: observation (the kernel's answer, with a control without the layer).
fn landlock_refuses_to_signal_the_parent_and_without_it_the_signal_goes() -> Result<(), Failed> {
    breaker(
        &["signal"],
        "privileges,access",
        &refused(EPERM),
        "limits,privileges",
    )
}

/// Verifies: REQ-PERM-122. Technique: partition.
/// Oracle: observation (the kernel's answer, with a control without the layer).
fn landlock_refuses_to_execute_and_without_it_the_program_runs() -> Result<(), Failed> {
    let (said, _) = run(&["privileges,access", "execute"], &[]);
    if said != Some(refused(EACCES)) {
        return Err(format!("executing under Landlock: {said:?}").into());
    }
    // The control: the probe becomes /bin/true, which says nothing and
    // ends by itself.
    let probe = Probe::start(&["limits,privileges", "execute"], &[]);
    match probe.ended() {
        ChildStatus::Exited(0) => Ok(()),
        other => Err(format!("the control ended as {other:?}, not as /bin/true").into()),
    }
}

/// Verifies: REQ-PERM-124. Technique: partition.
/// Oracle: observation (the helper's end by `SIGSYS`, with controls).
fn the_filter_ends_the_helper_at_a_call_off_its_list_and_without_it_the_call_runs()
-> Result<(), Failed> {
    for attack in [["open", ""], ["connect", "9"], ["execute", ""]] {
        let attack: Vec<&str> = attack.into_iter().filter(|part| !part.is_empty()).collect();
        for layers in ["privileges,calls", "all"] {
            let mut arguments = vec![layers];
            arguments.extend_from_slice(&attack);
            let (said, ended) = run(&arguments, &[]);
            if said.is_some() || ended != ChildStatus::Killed(Signal::SYS) {
                return Err(
                    format!("{attack:?} under {layers}: said {said:?}, ended {ended:?}").into(),
                );
            }
        }
    }
    // The controls: under the same layers the probe reaches its attack
    // and says what it was asked, so that the end above is the attack's
    // call and none before it; and under the other layers the call is
    // made, and refused by Landlock, which is no end.
    for layers in ["privileges,calls", "all"] {
        let (said, ended) = run(&[layers, "budget"], &[]);
        if !said.as_deref().is_some_and(|said| said.starts_with("ok "))
            || ended != ChildStatus::Killed(Signal::KILL)
        {
            return Err(
                format!("the control under {layers}: said {said:?}, ended {ended:?}").into(),
            );
        }
    }
    let (said, ended) = run(&["limits,privileges,access", "open"], &[]);
    if said != Some(refused(EACCES)) || ended != ChildStatus::Killed(Signal::KILL) {
        return Err(format!("the control: said {said:?}, ended {ended:?}").into());
    }
    Ok(())
}

/// Verifies: REQ-PERM-124. Technique: partition.
/// Oracle: observation (the helper's end by `SIGSYS`, with controls).
fn the_filter_lets_a_thread_be_made_and_ends_the_helper_at_a_process_and_without_it_the_process_runs()
-> Result<(), Failed> {
    // A list that holds `clone`: a thread is made -- its `clone3` answered
    // as unsupported, the C library's fallback to `clone` let run with a
    // thread's flags -- and a process, `clone` with a process's flags,
    // ends the helper.
    let (said, ended) = run(&["privileges,threads", "thread"], &[]);
    if said.as_deref() != Some("ok7") || ended != ChildStatus::Killed(Signal::KILL) {
        return Err(format!("the thread: said {said:?}, ended {ended:?}").into());
    }
    let (said, ended) = run(&["privileges,threads", "process"], &[]);
    if said.is_some() || ended != ChildStatus::Killed(Signal::SYS) {
        return Err(format!("the process: said {said:?}, ended {ended:?}").into());
    }
    // The control: without the filter the process is made.
    let (said, ended) = run(&["privileges", "process"], &[]);
    if said.as_deref() != Some("ok") || ended != ChildStatus::Killed(Signal::KILL) {
        return Err(format!("the control: said {said:?}, ended {ended:?}").into());
    }
    Ok(())
}

/// Verifies: REQ-PERM-122. Technique: partition, boundary.
/// Oracle: observation (the kernel's signal or refusal, with controls without the limits).
fn the_limits_end_a_write_refuse_memory_and_descriptors_and_without_them_all_succeed()
-> Result<(), Failed> {
    let directory = tempfile::tempdir().expect("a directory");
    let file = std::fs::File::create(directory.path().join("written")).expect("made");
    let (said, ended) = run(&["limits", "write"], &[(file.as_fd(), 1)]);
    if said.is_some() || ended != ChildStatus::Killed(Signal::XFSZ) {
        return Err(
            format!("a write beyond the file's limit: said {said:?}, ended {ended:?}").into(),
        );
    }
    let (said, _) = run(&["privileges", "write"], &[(file.as_fd(), 1)]);
    if said.as_deref() != Some("ok") {
        return Err(format!("the write's control said {said:?}").into());
    }
    breaker(&["grow"], "limits", &refused(12), "privileges")?;
    let (said, _) = run(&["limits", "files"], &[]);
    // 0, 1, 2 are the probe's own and its channel's copy a fourth: four
    // more of the eight, and the fifth refused.
    let count = |said: &Option<String>| -> Option<(usize, i32)> {
        let mut words = said.as_deref()?.strip_prefix("ok ")?.split(' ');
        Some((words.next()?.parse().ok()?, words.next()?.parse().ok()?))
    };
    match count(&said) {
        Some((4, 24)) => {}
        other => return Err(format!("descriptors under the limit: {said:?} {other:?}").into()),
    }
    match count(&run(&["privileges", "files"], &[]).0) {
        Some((copies, _)) if copies > 8 => Ok(()),
        other => Err(format!("descriptors without the limit: {other:?}").into()),
    }
}

/// Verifies: REQ-PERM-122. Technique: partition.
/// Oracle: observation (the flags as the kernel says them to the helper).
fn a_confined_helper_has_no_new_privileges_and_no_dump() -> Result<(), Failed> {
    // The control needs a host that starts the test without the flag.
    let status = std::fs::read_to_string("/proc/self/status").expect("the process's status");
    if status.lines().any(|line| line == "NoNewPrivs:\t1") {
        return Err(
            "this host started the test with no_new_privs set, where an unconfined \
                    helper has it too: run it where it is not (decision 0139)"
                .into(),
        );
    }
    let (said, _) = run(&["limits,privileges", "privileges"], &[]);
    if said.as_deref() != Some("ok true false Ok(Some(0))") {
        return Err(format!("confined: {said:?}").into());
    }
    let (said, _) = run(&["none", "privileges"], &[]);
    match said.as_deref() {
        Some(said) if said.starts_with("ok false true") => Ok(()),
        other => Err(format!("unconfined: {other:?}").into()),
    }
}

/// A helper that holds one capability, inheritable alone, has it taken
/// out by the layer, though it holds none effective or permitted: the
/// layer leaves a helper alone, without `capset`, only where every set is
/// empty already. Its control, without the layer, keeps it.
fn a_capability_held_inheritable_alone_is_dropped_and_without_the_layer_it_is_kept()
-> Result<(), Failed> {
    let (said, _) = run(&["inheritable,capabilities", "capabilities"], &[]);
    if said.as_deref() != Some("ok 0 0 0") {
        return Err(format!("dropped: {said:?}").into());
    }
    let (said, _) = run(&["inheritable", "capabilities"], &[]);
    let kept = format!("ok 0 0 {}", CapabilitySet::NET_RAW.bits());
    match said.as_deref() {
        Some(said) if said == kept => Ok(()),
        other => Err(format!("kept: {other:?}").into()),
    }
}

/// Verifies: REQ-PERM-125. Technique: partition.
/// Oracle: observation (the helper's `/proc/self/fd`, as the kernel lists it).
fn a_helper_holds_the_descriptors_it_is_given_and_no_other() -> Result<(), Failed> {
    use atomos_syscall::fs::{Mode, OFlags};
    // A descriptor of the test's that a forked child would inherit: not
    // close-on-exec.
    let inheritable = atomos_syscall::fs::open("/dev/null", OFlags::RDONLY, Mode::from_raw_mode(0))
        .expect("opened");
    atomos_syscall::io::fcntl_setfd(&inheritable, atomos_syscall::io::FdFlags::empty())
        .expect("left open across exec");
    let null = std::fs::File::open("/dev/null").expect("opened");
    // 0 the channel and 1 given; 2 not, so the standard library opens
    // /dev/null there before `main`; 3 the probe's copy of its channel, 4
    // the listing's own descriptor -- and nothing of the test's.
    let (said, _) = run(&["none", "table"], &[(null.as_fd(), 1)]);
    if said.as_deref() != Some("ok 0 1 2 3 4") {
        return Err(format!("the helper's table: {said:?}").into());
    }
    // The control: given, it is there.
    let (said, _) = run(
        &["none", "table"],
        &[(null.as_fd(), 1), (inheritable.as_fd(), 5)],
    );
    if said.as_deref() != Some("ok 0 1 2 3 4 5") {
        return Err(format!("the helper's table, given a fifth: {said:?}").into());
    }
    Ok(())
}

fn a_trace_a_process_outlives_its_helper_in_is_refused() -> Result<(), Failed> {
    // The shell starts a sleep under the tracer's filter, says its ID and
    // ends; the sleep goes on beyond the wait for the trace, and is ended
    // by the test, by a pidfd taken while it sleeps.
    let (mut channel, theirs) = UnixStream::pair().expect("a channel");
    let arguments = [
        OsStr::new("-c"),
        OsStr::new("/bin/sleep 60 >/dev/null & echo $!"),
    ];
    let mut traced = trace::traced(&Program {
        path: std::path::Path::new("/bin/sh"),
        arguments: &arguments,
        descriptors: &[(theirs.as_fd(), 1)],
        environment: &[],
    })
    .map_err(|error| atomos_error::said(&error))?;
    drop(theirs);
    let mut said = String::new();
    channel.read_to_string(&mut said).expect("its word");
    let sleep = said
        .trim()
        .parse()
        .ok()
        .and_then(atomos_syscall_process::process::Pid::from_raw)
        .and_then(|pid| {
            atomos_syscall::process::pidfd_open(pid, atomos_syscall::process::PidfdFlags::empty())
                .ok()
        });
    let ended = traced.helper().wait_within(Timeout::Answer.duration());
    let shown = format!("{traced:?}");
    let lingering = traced.finish(std::time::Duration::ZERO);
    if let Some(sleep) = &sleep {
        let _ = atomos_syscall::process::pidfd_send_signal(sleep, Signal::KILL);
    }
    if !shown.starts_with("Traced { helper: Helper") || !shown.contains("deadline: None") {
        return Err(format!("the tracer shown as {shown}").into());
    }
    if sleep.is_none() || !matches!(ended, Ok(Some(ChildStatus::Exited(0)))) {
        return Err(format!("the shell said {said:?} and ended as {ended:?}").into());
    }
    if !matches!(lingering, Err(trace::Error::Lingering { .. })) {
        return Err(format!("a trace a sleep outlived: {lingering:?}").into());
    }
    // The control: the shell alone, its trace whole within the wait.
    let arguments = [OsStr::new("-c"), OsStr::new("exit 0")];
    let mut traced = trace::traced(&Program {
        path: std::path::Path::new("/bin/sh"),
        arguments: &arguments,
        descriptors: &[],
        environment: &[],
    })
    .map_err(|error| atomos_error::said(&error))?;
    let ended = traced.helper().wait_within(Timeout::Answer.duration());
    if !matches!(ended, Ok(Some(ChildStatus::Exited(0)))) {
        return Err(format!("the control's shell ended as {ended:?}").into());
    }
    // Asked with a wait that reaches past the clock's end: no deadline.
    match traced.finish(std::time::Duration::MAX) {
        Ok(trace) if !trace.numbers().is_empty() => Ok(()),
        other => Err(format!("the control's trace: {other:?}").into()),
    }
}

/// Verifies: REQ-PERM-124. Technique: partition.
/// Oracle: observation (the program's end by `SIGSYS`, with controls).
fn the_filter_ends_a_program_at_an_x32_call_or_another_architecture_s_and_runs_its_own()
-> Result<(), Failed> {
    let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let write = |name: &str, contents: Vec<u8>| {
        let path = directory.path().join(name);
        atomos_testkit::executable::write(&path, contents, 0o755);
        path.to_string_lossy().into_owned()
    };
    let own = write("own", program_of_64_bits(EXIT_OF_64_BITS));
    let x32 = write(
        "x32",
        program_of_64_bits(&[GETPID_OF_X32, EXIT_OF_64_BITS].concat()),
    );
    let foreign = write("foreign", program_of_32_bits(EXIT_OF_32_BITS));
    // The control of the filter: a program whose one call is on the list
    // runs under it, so that an end below is the call's, not the exec's.
    let (said, ended) = run(&["privileges,executing", "run", &own], &[]);
    if said.is_some() || ended != ChildStatus::Exited(0) {
        return Err(format!("x86-64's own exit under the filter: {said:?}, {ended:?}").into());
    }
    for program in [&x32, &foreign] {
        let (said, ended) = run(&["privileges,executing", "run", program], &[]);
        if said.is_some() || ended != ChildStatus::Killed(Signal::SYS) {
            return Err(format!("{program} under the filter: {said:?}, {ended:?}").into());
        }
        // The control: without the filter, the program runs to its end --
        // on a host that runs 32-bit programs; atomos's images do not
        // (`ia32_emulation=0`), and `exec` refuses it with `ENOEXEC`.
        let (said, ended) = run(&["privileges", "run", program], &[]);
        if said.as_deref() == Some("refused 8") {
            return Err(format!(
                "this host does not run {program}: no 32-bit programs (ia32_emulation=0), so \
                 the control cannot succeed; run it where they run (decision 0139)"
            )
            .into());
        }
        if said.is_some() || ended != ChildStatus::Exited(0) {
            return Err(format!("{program} without the filter: {said:?}, {ended:?}").into());
        }
    }
    Ok(())
}

/// The process ID of `helper`, as the kernel says it of its pidfd.
fn process_of(helper: &Helper) -> String {
    use std::os::fd::AsRawFd as _;
    let described =
        std::fs::read_to_string(format!("/proc/self/fdinfo/{}", helper.pidfd().as_raw_fd()))
            .expect("the pidfd described");
    described
        .lines()
        .find_map(|line| line.strip_prefix("Pid:"))
        .map(|pid| pid.trim().to_owned())
        .expect("its process")
}

/// Verifies: REQ-PERM-122. Technique: partition.
/// Oracle: observation (the kernel's answer to a process of the helper's user).
fn an_undumpable_helper_s_memory_and_environment_are_closed_to_its_user_and_open_without_it()
-> Result<(), Failed> {
    // The test is a process of the helper's user, and its parent -- which
    // Yama lets open another's memory at a scope of 0 or 1 alone, where the
    // control can succeed; atomos's images set 2.
    let scope = std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope")
        .map_or(0, |scope| scope.trim().parse().unwrap_or(3));
    if scope >= 2 {
        return Err(format!(
            "this host's kernel.yama.ptrace_scope is {scope}: no process opens another's \
             memory, so the control cannot succeed; run it where it is 0 or 1 (decision 0139)"
        )
        .into());
    }
    for (layers, opens) in [("privileges", false), ("limits", true)] {
        let mut probe = Probe::start(&[layers, "budget"], &[]);
        let said = probe.said();
        let process = process_of(&probe.helper);
        let memory = std::fs::File::open(format!("/proc/{process}/mem")).map(drop);
        let environment = std::fs::read(format!("/proc/{process}/environ")).map(drop);
        probe.helper.end().expect("ended");
        if !said.as_deref().is_some_and(|said| said.starts_with("ok ")) {
            return Err(format!("the probe under {layers} said {said:?}").into());
        }
        for (what, opened) in [("memory", &memory), ("environment", &environment)] {
            let refused = matches!(opened, Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied);
            if opened.is_ok() != opens || (!opens && !refused) {
                return Err(format!("its {what} under {layers}: {opened:?}").into());
            }
        }
    }
    Ok(())
}

fn a_helper_outlives_the_thread_that_asked_for_it_and_ends_with_its_parent_and_without_the_signal_lives_on()
-> Result<(), Failed> {
    // Asked from a thread that ends at once, as a pool's retires: the
    // helper is the launcher's thread's child, and works on.
    let (mut probe, thread) = std::thread::spawn(|| {
        let probe = Probe::start(&["all", "budget"], &[]);
        let thread = atomos_syscall::thread::gettid().expect("its ID");
        (probe, thread.as_raw_nonzero().get())
    })
    .join()
    .expect("the asking thread ended");
    let deadline = Instant::now() + Timeout::Answer.duration();
    while std::path::Path::new(&format!("/proc/self/task/{thread}")).exists()
        && Instant::now() < deadline
    {
        std::thread::yield_now();
    }
    let said = probe.said();
    if !said.as_deref().is_some_and(|said| said.starts_with("ok ")) {
        return Err(format!("the probe, its asking thread gone, said {said:?}").into());
    }
    let running = probe
        .helper
        .wait_within(std::time::Duration::ZERO)
        .expect("waited");
    probe.helper.end().expect("ended");
    if running.is_some() {
        return Err(format!("the probe ended with the thread that asked: {running:?}").into());
    }
    // Its parent process ended, without ending it: the parent-death signal
    // ends it; without the signal it lives on, an orphan, ended here.
    for (layers, ends) in [("all", true), ("privileges", false)] {
        let out = atomos_testkit::run::cleared(this_binary())
            .args([PARENT, layers])
            .envs(std::env::var_os("LLVM_PROFILE_FILE").map(|file| ("LLVM_PROFILE_FILE", file)))
            .output()
            .expect("the parent ran");
        let said = String::from_utf8_lossy(&out.stdout).into_owned();
        let Some((process, word)) = said.trim_end().split_once(' ') else {
            return Err(format!("the parent under {layers} said {said:?}").into());
        };
        if !word.starts_with("ok ") {
            return Err(format!("the probe under {layers} said {word}").into());
        }
        let raw: i32 = process.parse().expect("a process ID");
        let pid = atomos_syscall_process::process::Pid::from_raw(raw).expect("a process ID");
        // Gone, or a zombie its new parent has yet to wait for (`Z`) or is
        // waiting for now (`X`, until the kernel lets its ID go): a reaper
        // that waits for its orphans as they end, as the runner's stage
        // does, reaps it between two looks.
        let ended = || {
            std::fs::read_to_string(format!("/proc/{raw}/stat")).map_or(true, |stat| {
                stat.rsplit_once(") ")
                    .is_some_and(|(_, rest)| rest.starts_with(['Z', 'X']))
            })
        };
        let deadline = Instant::now() + Timeout::Answer.duration();
        while ends && !ended() && Instant::now() < deadline {
            std::thread::yield_now();
        }
        let gone = ended();
        if !gone {
            let _ = atomos_syscall_process::process::kill_process(pid, Signal::KILL);
        }
        if gone != ends {
            return Err(format!("under {layers}, its parent gone, it ended: {gone}").into());
        }
    }
    Ok(())
}

/// Verifies: REQ-PERM-122. Technique: partition.
/// Oracle: observation (the helper's end by the kernel's `SIGKILL`, with a control).
fn a_helper_that_computes_ends_at_its_processor_time_and_without_the_limit_goes_on()
-> Result<(), Failed> {
    // Beyond the probe's two seconds.
    let mut probe = Probe::start(&["limits", "spin", "3"], &[]);
    let said = probe.said();
    let ended = probe
        .helper
        .wait_within(Timeout::Answer.duration())
        .expect("waited");
    if said.is_some() || ended != Some(ChildStatus::Killed(Signal::KILL)) {
        return Err(format!("a helper beyond its time: {said:?}, {ended:?}").into());
    }
    // Soft and hard alike, the limit ends it by SIGKILL with no SIGXCPU
    // before, and its parent says it as that.
    let said_ended = ended.map(|ended| Ending(ended).to_string());
    if said_ended.as_deref() != Some("SIGKILL ended it") {
        return Err(format!("a helper beyond its time said as {said_ended:?}").into());
    }
    let (said, _) = run(&["privileges", "spin", "3"], &[]);
    if said.as_deref() != Some("ok") {
        return Err(format!("the control without the limit said {said:?}").into());
    }
    Ok(())
}

/// Verifies: REQ-PERM-122, REQ-PERM-123. Technique: partition.
/// Oracle: observation (the helper's exit status, 71, with a control).
fn a_helper_that_cannot_confine_itself_ends_and_never_works_unconfined() -> Result<(), Failed> {
    let (said, ended) = run(&["threaded", "budget"], &[]);
    if said.is_some() || ended != ChildStatus::Exited(UNCONFINED) {
        return Err(format!("a helper with a second thread: {said:?}, {ended:?}").into());
    }
    // The control: one thread, confined, at work.
    let (said, _) = run(&["all", "budget"], &[]);
    if !said.as_deref().is_some_and(|said| said.starts_with("ok ")) {
        return Err(format!("the control said {said:?}").into());
    }
    Ok(())
}

fn a_tracer_that_cannot_trace_says_why() -> Result<(), Failed> {
    let missing = trace::traced(&Program {
        path: std::path::Path::new("/nonexistent/atomos-helper"),
        arguments: &[],
        descriptors: &[],
        environment: &[],
    });
    if !matches!(missing, Err(trace::Error::Start(_))) {
        return Err(format!("a missing helper: {missing:?}").into());
    }
    // A thread already under a filter with a listener cannot be given a
    // second: the tracer's starting thread inherits this one's.
    let refused = std::thread::spawn(|| {
        atomos_syscall::thread::set_no_new_privs(true).expect("set");
        let _listener = atomos_syscall::seccomp::seccomp_set_mode_filter_listener(&[
            atomos_syscall::seccomp::Instruction::give(atomos_syscall::seccomp::Action::Allow),
        ])
        .expect("installed");
        trace::traced(&Program {
            path: std::path::Path::new("/bin/true"),
            arguments: &[],
            descriptors: &[],
            environment: &[],
        })
        .map(drop)
    })
    .join()
    .expect("the thread ended");
    match refused {
        Err(trace::Error::Filter(atomos_syscall_process::Errno::BUSY)) => Ok(()),
        other => Err(format!("a tracer under another's listener: {other:?}").into()),
    }
}

/// The layers' calls, in the order `confine` lays them: the five limits,
/// the signal of the starting thread's end, the capabilities read -- and
/// no `capset`, as a probe started without any holds none to drop, nor
/// `CAP_SETPCAP`, so its bounding set is not asked --, `no_new_privs` and
/// the dump, Landlock's ABI asked and its domain made and entered, the
/// filter.
const LAID: [&str; 13] = [
    "prlimit64",
    "prlimit64",
    "prlimit64",
    "prlimit64",
    "prlimit64",
    "prctl",
    "capget",
    "prctl",
    "prctl",
    "landlock_create_ruleset",
    "landlock_create_ruleset",
    "landlock_restrict_self",
    "seccomp",
];

/// The calls a start makes beside its layers, none of them a wait on a
/// timer, an event or another process: memory taken or given back, a
/// descriptor's flags read or closed (the standard library's debug build
/// checks one it closes) and the thread count's read of its directory.
/// Each may wait for the kernel's own work, a page read in, as any call
/// may; none waits for anything the helper asks for.
const BESIDE_THE_LAYERS: [&str; 11] = [
    "brk",
    "mmap",
    "munmap",
    "mremap",
    "madvise",
    "close",
    "fcntl",
    "openat",
    "newfstatat",
    "fstat",
    "getdents64",
];

/// The calls of a start of the probe's under the tracer, by name, every one
/// from its first in the child on: `breaker` laid into it, if any
/// (`intrude`).
fn traced_start(breaker: Option<&str>) -> Result<Vec<&'static str>, Failed> {
    let (channel, theirs) = UnixStream::pair().expect("a channel");
    let binary = this_binary();
    let mut arguments = vec![OsStr::new(PROBE), OsStr::new("all"), OsStr::new("budget")];
    arguments.extend(breaker.map(OsStr::new));
    let environment = environment();
    let environment: Vec<&OsStr> = environment.iter().map(OsString::as_os_str).collect();
    let mut traced = trace::traced(&Program {
        path: &binary,
        arguments: &arguments,
        descriptors: &[(theirs.as_fd(), 0)],
        environment: &environment,
    })
    .map_err(|error| atomos_error::said(&error))?;
    drop(theirs);
    let word = said(&channel, traced.helper());
    if !word.as_deref().is_some_and(|word| word.starts_with("ok ")) {
        return Err(format!("the traced start said {word:?}").into());
    }
    let _ = traced.helper().end();
    let trace = traced
        .finish(Timeout::Answer.duration())
        .map_err(|error| atomos_error::said(&error))?;
    Ok(trace
        .numbers()
        .iter()
        .map(|&number| {
            u32::try_from(number)
                .ok()
                .and_then(SystemCall::from_number)
                .map_or("unnamed", SystemCall::word)
        })
        .collect())
}

/// Whether the calls `names` of a start keep to its mechanism: its span --
/// from the reading of its processor time, the last call of that name
/// before the filter, to its first word, the first `sendto` after it --
/// counts the process's threads before its first limit, holds the
/// layers' calls in their order and then the word, and beside them only
/// calls that wait for nothing the helper asks for. Where it does not, why.
fn keeps_to_the_mechanism(names: &[&str]) -> Result<(), String> {
    let sealed = names
        .iter()
        .rposition(|&name| name == "seccomp")
        .ok_or_else(|| format!("no filter installed: {names:?}"))?;
    let read = names[..sealed]
        .iter()
        .rposition(|&name| name == "clock_gettime")
        .ok_or_else(|| format!("no processor time read before the filter: {names:?}"))?;
    let word = names[sealed..]
        .iter()
        .position(|&name| name == "sendto")
        .ok_or_else(|| format!("no word said after the filter: {names:?}"))?;
    let whole = &names[read + 1..=sealed + word];
    let counted = whole.iter().rposition(|&name| name == "getdents64");
    let limited = whole.iter().position(|&name| name == "prlimit64");
    if !matches!((counted, limited), (Some(counted), Some(limited)) if counted < limited) {
        return Err(format!(
            "the start's span does not count its threads before its limits: {whole:?}"
        ));
    }
    let span: Vec<&str> = whole
        .iter()
        .copied()
        .filter(|name| !BESIDE_THE_LAYERS.contains(name))
        .collect();
    let mut expected = LAID.to_vec();
    expected.push("sendto");
    if span == expected {
        Ok(())
    } else {
        Err(format!(
            "the start's span, its calls beside the layers set aside, is {span:?}, \
             not the layers and the word, {expected:?}; every call: {names:?}"
        ))
    }
}

/// Verifies: REQ-PERM-122. Technique: scenario.
/// Oracle: observation (the helper's calls, as a seccomp listener traces them).
fn the_layers_are_laid_in_their_order_and_nothing_in_the_start_waits() -> Result<(), Failed> {
    // The probe starts holding no capability, as a helper of a unit granted
    // none does: this thread's sets emptied first, which its children take
    // -- a host may hand its processes one inheritable (the build VMs hand
    // CAP_WAKE_ALARM), which the layer drops with a `capset`.
    let none = CapabilitySet::empty();
    thread::set_capabilities(CapabilitySets {
        effective: none,
        permitted: none,
        inheritable: none,
    })
    .map_err(|error| {
        format!(
            "the test's capabilities could not be dropped: {}",
            atomos_error::said(&error)
        )
    })?;
    // The mechanism of SE-3's budget, which no load changes: the helper lays
    // its layers in their order and says its first word with nothing
    // between that waits -- no timer, no event, no other process.
    keeps_to_the_mechanism(&traced_start(None)?)?;
    // The breaker: a wait on a timer laid into the span is found, by its
    // call -- a wait the processor time does not count.
    let slept = traced_start(Some("slept"))?;
    match keeps_to_the_mechanism(&slept) {
        Err(why) if why.contains("\"clock_nanosleep\", \"prlimit64\"") => Ok(()),
        other => Err(format!("a start that slept kept to the mechanism: {other:?}").into()),
    }
}

/// A start of the probe's, as the budget's probe says it and its parent
/// reads it.
#[derive(Debug, Clone, Copy)]
struct Start {
    /// The processor time of its span: from its own reading before its
    /// layers to its parent's once it has said its first word, in
    /// nanoseconds.
    processor: u128,
    /// The time its layers took on the wall clock, in nanoseconds.
    wall: u128,
}

/// The probe's start, `breaker` laid into it, if any (`intrude`).
fn start(breaker: Option<&str>) -> Start {
    let mut arguments = vec!["all", "budget"];
    arguments.extend(breaker);
    let mut probe = Probe::start(&arguments, &[]);
    let said = probe.said();
    let words: Vec<&str> = said
        .as_deref()
        .and_then(|said| said.strip_prefix("ok "))
        .map_or_else(Vec::new, |words| words.split(' ').collect());
    let (Some(before), Some(wall), Some(switched)) = (
        words.first().and_then(|word| word.parse::<u128>().ok()),
        words.get(1).and_then(|word| word.parse::<u128>().ok()),
        words.get(2).and_then(|word| word.parse::<u64>().ok()),
    ) else {
        panic!("the budget's probe said {said:?}")
    };
    let pid = process_of(&probe.helper)
        .parse()
        .ok()
        .and_then(Pid::from_raw)
        .expect("its process");
    // Its clock read once it has left its processor for its wait for this
    // end of it: the switch the kernel counts after it counted its time.
    let deadline = Instant::now() + Timeout::Answer.duration();
    while switches(Some(pid)).is_some_and(|now| now <= switched) && Instant::now() < deadline {
        std::thread::yield_now();
    }
    let waiting = switches(Some(pid)).is_some_and(|now| now > switched);
    let after = processor_time(Some(pid));
    probe.helper.end().expect("ended");
    match after {
        Some(after) if waiting && before <= after => Start {
            processor: after - before,
            wall,
        },
        _ => panic!(
            "the budget's probe said {said:?}; it had left its processor: {waiting}; its \
             processor time was {after:?}"
        ),
    }
}

#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn the_layers_take_within_the_start_budget_of_processor_time() -> Result<(), Failed> {
    // SE-3's budget at its percentile, the 95th, of forty starts alone on
    // their core, counted in what the start does -- the processor time of
    // its one thread -- and not on the wall clock, which counts the waits
    // of a loaded machine's run queue too (measurement 0128: a wall-clock
    // latency is measured where the machine has room, never gated). A
    // guest's processor time still holds what its host took the processor
    // away for, which an Azure guest is told nothing of: at a tenth of the
    // budget, room enough. Each start is apart, held to one processor
    // with the helper it starts (atomos_testkit::budget::held).
    let since = held::counts();
    let runs = START.runs(
        since,
        || (),
        |()| u64::try_from(start(None).processor).unwrap_or(u64::MAX),
    );
    let judged = START
        .judged(&runs)
        .map_err(|error| atomos_error::said(&error))?;
    println!("{judged}");
    // The breaker: twice the budget's work laid into the span is counted.
    let spun = start(Some("spun"));
    if spun.processor < 2 * u128::from(BUDGET_NANOSECONDS) {
        return Err(format!("a start that worked twice its budget counted {spun:?}").into());
    }
    Ok(())
}

#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn the_start_budget_measured() {
    let layers: Vec<Start> = (0..300).map(|_| start(None)).collect();
    // Each by the one definition of a quantile (Hyndman and Fan's eighth).
    let percentiles = |values: Vec<u128>| {
        let values: Vec<i64> = values
            .into_iter()
            .map(|value| i64::try_from(value).expect("nanoseconds within i64"))
            .collect();
        let sample = Sample::of_integers(&values).expect("starts");
        format!(
            "p50 {} p95 {} p99 {} max {}",
            sample.median_rounded(),
            sample.quantile_rounded(Level::percent::<95>()),
            sample.quantile_rounded(Level::percent::<99>()),
            sample.most_rounded()
        )
    };
    let walls = percentiles(layers.iter().map(|start| start.wall).collect());
    let processors = percentiles(layers.iter().map(|start| start.processor).collect());
    let starts = percentiles(
        (0..300)
            .map(|_| {
                let started = Instant::now();
                let mut probe = Probe::start(&["all", "budget"], &[]);
                let _ = probe.said();
                let took = started.elapsed().as_nanos();
                let _ = probe.helper.end();
                took
            })
            .collect(),
    );
    println!(
        "layers on the wall clock: {walls} ns; the span's processor time: {processors} ns; \
         started to its first word: {starts} ns"
    );
}
