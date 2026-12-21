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

use std::ffi::{OsStr, OsString};
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd as _, BorrowedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt as _;
use std::path::PathBuf;
use std::time::Instant;

use atomos_confinement::launch::{Helper, Program};
use atomos_confinement::layers::{
    self, Confinement, Limits, UNCONFINED, forbid_privileges, limit_resources, restrict_access,
    restrict_system_calls,
};
use atomos_confinement::system_calls::{AllowList, Entry, REFUSED};
use atomos_confinement::trace;
use atomos_syscall::process::{ChildStatus, Resource};
use atomos_syscall::seccomp::SystemCall;
use atomos_syscall::time::{ClockId, clock_gettime};
use atomos_syscall_process::process::Signal;
use atomos_testkit::timeout::Timeout;
use libtest_mimic::{Arguments, Failed, Trial};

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
/// SE-3's 3 ms at the 95th percentile (measurement 0128).
const BUDGET_NANOSECONDS: u128 = 3_000_000;

fn main() {
    let arguments: Vec<String> = std::env::args().collect();
    if arguments.get(1).map(String::as_str) == Some(PROBE) {
        probe(&arguments[2..]);
    }
    if arguments.get(1).map(String::as_str) == Some(PARENT) {
        parent(&arguments[2..]);
    }
    let tests = vec![
        Trial::test(
            "a_confined_helper_does_its_work_with_the_calls_its_list_allows",
            a_confined_helper_does_its_work_with_the_calls_its_list_allows,
        ),
        Trial::test(
            "the_list_is_the_trace_of_the_work",
            the_list_is_the_trace_of_the_work,
        ),
        Trial::test(
            "landlock_refuses_a_path_and_without_it_the_path_opens",
            landlock_refuses_a_path_and_without_it_the_path_opens,
        ),
        Trial::test(
            "landlock_refuses_a_descriptor_of_the_parent_s_and_without_it_it_opens",
            landlock_refuses_a_descriptor_of_the_parent_s_and_without_it_it_opens,
        ),
        Trial::test(
            "landlock_refuses_a_tcp_connection_and_without_it_it_is_made",
            landlock_refuses_a_tcp_connection_and_without_it_it_is_made,
        ),
        Trial::test(
            "landlock_refuses_an_abstract_socket_outside_and_without_it_it_connects",
            landlock_refuses_an_abstract_socket_outside_and_without_it_it_connects,
        ),
        Trial::test(
            "landlock_refuses_to_signal_the_parent_and_without_it_the_signal_goes",
            landlock_refuses_to_signal_the_parent_and_without_it_the_signal_goes,
        ),
        Trial::test(
            "landlock_refuses_to_execute_and_without_it_the_program_runs",
            landlock_refuses_to_execute_and_without_it_the_program_runs,
        ),
        Trial::test(
            "the_filter_ends_the_helper_at_a_call_off_its_list_and_without_it_the_call_runs",
            the_filter_ends_the_helper_at_a_call_off_its_list_and_without_it_the_call_runs,
        ),
        Trial::test(
            "the_limits_end_a_write_refuse_memory_and_descriptors_and_without_them_all_succeed",
            the_limits_end_a_write_refuse_memory_and_descriptors_and_without_them_all_succeed,
        ),
        Trial::test(
            "the_filter_ends_a_program_at_an_x32_call_or_another_architecture_s_and_runs_its_own",
            the_filter_ends_a_program_at_an_x32_call_or_another_architecture_s_and_runs_its_own,
        ),
        Trial::test(
            "an_undumpable_helper_s_memory_and_environment_are_closed_to_its_user_and_open_without_it",
            an_undumpable_helper_s_memory_and_environment_are_closed_to_its_user_and_open_without_it,
        ),
        Trial::test(
            "a_helper_outlives_the_thread_that_asked_for_it_and_ends_with_its_parent_and_without_the_signal_lives_on",
            a_helper_outlives_the_thread_that_asked_for_it_and_ends_with_its_parent_and_without_the_signal_lives_on,
        ),
        Trial::test(
            "a_helper_that_computes_ends_at_its_processor_time_and_without_the_limit_goes_on",
            a_helper_that_computes_ends_at_its_processor_time_and_without_the_limit_goes_on,
        ),
        Trial::test(
            "a_helper_that_cannot_confine_itself_ends_and_never_works_unconfined",
            a_helper_that_cannot_confine_itself_ends_and_never_works_unconfined,
        ),
        Trial::test(
            "a_confined_helper_has_no_new_privileges_and_no_dump",
            a_confined_helper_has_no_new_privileges_and_no_dump,
        ),
        Trial::test(
            "a_helper_holds_the_descriptors_it_is_given_and_no_other",
            a_helper_holds_the_descriptors_it_is_given_and_no_other,
        ),
        Trial::test(
            "a_tracer_that_cannot_trace_says_why",
            a_tracer_that_cannot_trace_says_why,
        ),
        Trial::test(
            "a_trace_a_process_outlives_its_helper_in_is_refused",
            a_trace_a_process_outlives_its_helper_in_is_refused,
        ),
        Trial::test(
            "the_layers_are_laid_within_the_start_budget",
            the_layers_are_laid_within_the_start_budget,
        ),
        // A measurement, run by hand: "a measurement: run it with
        // --ignored when the layers or the kernel change" (measurement 0128).
        Trial::test("the_start_budget_measured", || {
            the_start_budget_measured();
            Ok(())
        })
        .with_ignored_flag(true),
    ];
    libtest_mimic::run(&Arguments::from_args(), tests).exit();
}

// ---------------------------------------------------------------------------
// The probe: a helper, in this binary.
// ---------------------------------------------------------------------------

/// The probe's work: `arguments` are the layers -- `all`, `traced` (all of
/// them, the list every call), `none`, `threaded` (all of them, by a probe
/// with a second thread), or some of `limits`, `privileges`, `access`,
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
    let started = Instant::now();
    let laid = lay(layers);
    let took = started.elapsed();
    let said = match laid {
        Ok(()) => attack(&mut channel, &arguments[1..], took.as_nanos()),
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
    let said = receiver
        .recv_timeout(Timeout::Answer.duration())
        .unwrap_or_default();
    let process = process_of(&helper);
    let _ = write!(std::io::stdout().lock(), "{process} {said}");
    std::process::exit(0)
}

/// The layers named, laid in their order.
fn lay(layers: &str) -> Result<(), layers::Error> {
    match layers {
        "all" => {
            let list = AllowList::read(LIST).unwrap_or_else(|_| AllowList::of([]));
            layers::confine(&Confinement {
                limits: LIMITS,
                system_calls: &list,
            });
            Ok(())
        }
        "traced" => {
            layers::confine(&Confinement {
                limits: LIMITS,
                system_calls: &every_call(),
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
            });
            Ok(())
        }
        some => {
            let named: Vec<&str> = some.split(',').collect();
            if named.contains(&"limits") {
                limit_resources(&LIMITS)?;
            }
            if named.contains(&"privileges") {
                forbid_privileges()?;
            }
            if named.contains(&"access") {
                restrict_access()?;
            }
            if named.contains(&"calls") {
                let list = AllowList::read(LIST).unwrap_or_else(|_| AllowList::of([]));
                restrict_system_calls(&list)?;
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

/// A list of every call Linux 6.12 knows but those no helper may make: a
/// filter that ends a helper at no call its list could hold, for the run
/// its list is traced from.
fn every_call() -> AllowList {
    AllowList::of(
        (0..=u32::from(u16::MAX))
            .filter_map(SystemCall::from_number)
            .filter(|call| REFUSED.iter().all(|&(name, _)| name != call.word()))
            .map(|call| Entry { call, reason: None }),
    )
}

/// What came of an outcome, as the probe says it: `ok` and what it read,
/// or `refused` and the error number.
fn outcome(result: std::io::Result<String>) -> String {
    match result {
        Ok(read) => format!("ok{read}"),
        Err(error) => format!("refused {}", error.raw_os_error().unwrap_or(-1)),
    }
}

/// The attack named in `arguments`, made; what came of it.
fn attack(channel: &mut UnixStream, arguments: &[String], took: u128) -> String {
    let argument = |at: usize| arguments.get(at).map_or("", String::as_str);
    // Asked by the attacks that need it alone: the work makes no call it
    // does not need.
    let parent = std::os::unix::process::parent_id;
    match argument(0) {
        "work" => outcome(work(channel)),
        "budget" => format!("ok {took}"),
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
        "execute" => outcome(Err(std::process::Command::new("/bin/true").exec())),
        // A program of the test's, executed in the probe's place.
        "run" => outcome(Err(std::process::Command::new(argument(1)).exec())),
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
            atomos_syscall::process::getrlimit(Resource::Core).map(|limit| limit.maximum),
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

/// This binary, as the helper's program.
fn this_binary() -> PathBuf {
    std::env::current_exe()
        .unwrap_or_else(|error| panic!("this test's binary: {}", atomos_error::said(&error)))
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
        let mut channel = self.channel.try_clone().expect("a copy");
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut line = Vec::new();
            let mut byte = [0_u8; 1];
            while matches!(channel.read(&mut byte), Ok(1)) && byte[0] != b'\n' {
                line.push(byte[0]);
            }
            let _ = sender
                .send((!line.is_empty()).then(|| String::from_utf8_lossy(&line).into_owned()));
        });
        let Ok(said) = receiver.recv_timeout(Timeout::Answer.duration()) else {
            let ended = self.helper.end();
            panic!(
                "the probe said nothing within {:?}: {ended:?}",
                Timeout::Answer.duration()
            )
        };
        said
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
        return Err(format!("the work said {said:?}").into());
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
    // The layers, in the order `confine` lays them and with nothing
    // between them but memory taken or given back and the ruleset's
    // descriptor closed: the threads counted, the five limits, the signal
    // of the starting thread's end, no_new_privs and the dump, Landlock's
    // ABI asked and its domain made and entered, the filter.
    let names: Vec<&str> = trace
        .numbers()
        .iter()
        .filter_map(|&number| SystemCall::from_number(u32::try_from(number).ok()?))
        .map(SystemCall::word)
        .collect();
    let order = [
        "prlimit64",
        "prlimit64",
        "prlimit64",
        "prlimit64",
        "prlimit64",
        "prctl",
        "prctl",
        "prctl",
        "landlock_create_ruleset",
        "landlock_create_ruleset",
        "landlock_restrict_self",
        "seccomp",
    ];
    // From the thread count's last read of its directory to the filter:
    // the runtime reads a limit of its own before `main`, and the
    // standard library's debug build checks a descriptor it closes
    // (`fcntl`).
    let sealed = names.iter().rposition(|&name| name == "seccomp");
    let counted = sealed.and_then(|sealed| {
        names[..sealed]
            .iter()
            .rposition(|&name| name == "getdents64")
    });
    let laid: Vec<&str> = match (counted, sealed) {
        (Some(counted), Some(sealed)) => names[counted + 1..=sealed]
            .iter()
            .copied()
            .filter(|name| {
                ![
                    "brk", "mmap", "munmap", "mremap", "madvise", "close", "fcntl",
                ]
                .contains(name)
            })
            .collect(),
        _ => Vec::new(),
    };
    if laid != order {
        return Err(format!("the layers not in their order: {names:?}").into());
    }
    let list = AllowList::read(LIST).map_err(|error| atomos_error::said(&error))?;
    let comparison = list.compared(&after);
    if comparison.agrees() {
        return Ok(());
    }
    if std::env::var_os("ATOMOS_BLESS").is_some() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(LIST_FILE);
        std::fs::write(&path, list.regenerated(&after).to_string()).expect("written");
        return Ok(());
    }
    Err(format!(
        "the probe's work made calls its list does not hold: {:?}; and the list holds calls it \
         no longer made: {:?}; ATOMOS_BLESS=1 writes {LIST_FILE} from the trace",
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
    )
    .into())
}

fn landlock_refuses_a_path_and_without_it_the_path_opens() -> Result<(), Failed> {
    breaker(
        &["open"],
        "privileges,access",
        &refused(EACCES),
        "limits,privileges",
    )
}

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

fn landlock_refuses_a_tcp_connection_and_without_it_it_is_made() -> Result<(), Failed> {
    // Bound by the test and held while the probe connects: the kernel's
    // port, the test's alone (§5d rule 37).
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bound");
    let port = listener.local_addr().expect("its port").port().to_string();
    let broken = breaker(
        &["connect", &port],
        "privileges,access",
        &refused(EACCES),
        "limits,privileges",
    );
    drop(listener);
    broken
}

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

fn landlock_refuses_to_signal_the_parent_and_without_it_the_signal_goes() -> Result<(), Failed> {
    breaker(
        &["signal"],
        "privileges,access",
        &refused(EPERM),
        "limits,privileges",
    )
}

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

fn a_helper_holds_the_descriptors_it_is_given_and_no_other() -> Result<(), Failed> {
    use atomos_syscall::fs::{Mode, OFlags};
    // A descriptor of the test's that a forked child would inherit: not
    // close-on-exec.
    let inheritable = atomos_syscall::fs::open("/dev/null", OFlags::RDONLY, Mode::from_raw_mode(0))
        .expect("opened");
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

/// A program of x86-64 as small as one is: its header, one segment, and
/// `code` at its start, loaded at 4 MiB.
fn program_of_64_bits(code: &[u8]) -> Vec<u8> {
    let length = u64::try_from(64 + 56 + code.len()).expect("small");
    let mut file = Vec::new();
    file.extend_from_slice(b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0");
    file.extend_from_slice(&2_u16.to_le_bytes()); // an executable
    file.extend_from_slice(&0x3e_u16.to_le_bytes()); // x86-64
    file.extend_from_slice(&1_u32.to_le_bytes());
    file.extend_from_slice(&(0x40_0000_u64 + 120).to_le_bytes()); // its start
    file.extend_from_slice(&64_u64.to_le_bytes()); // its program header
    file.extend_from_slice(&0_u64.to_le_bytes());
    file.extend_from_slice(&0_u32.to_le_bytes());
    for half in [64_u16, 56, 1, 0, 0, 0] {
        file.extend_from_slice(&half.to_le_bytes());
    }
    file.extend_from_slice(&1_u32.to_le_bytes()); // loaded
    file.extend_from_slice(&5_u32.to_le_bytes()); // read and executed
    for word in [0, 0x40_0000, 0x40_0000, length, length, 0x1000] {
        file.extend_from_slice(&u64::to_le_bytes(word));
    }
    file.extend_from_slice(code);
    file
}

/// A program of 32-bit x86, `code` at its start: what the kernel runs
/// through its IA-32 emulation, its calls those of another architecture.
fn program_of_32_bits(code: &[u8]) -> Vec<u8> {
    let length = u32::try_from(52 + 32 + code.len()).expect("small");
    let mut file = Vec::new();
    file.extend_from_slice(b"\x7fELF\x01\x01\x01\0\0\0\0\0\0\0\0\0");
    file.extend_from_slice(&2_u16.to_le_bytes());
    file.extend_from_slice(&3_u16.to_le_bytes()); // i386
    file.extend_from_slice(&1_u32.to_le_bytes());
    for word in [0x0804_8000 + 84, 52, 0, 0] {
        file.extend_from_slice(&u32::to_le_bytes(word));
    }
    for half in [52_u16, 32, 1, 0, 0, 0] {
        file.extend_from_slice(&half.to_le_bytes());
    }
    for word in [1, 0, 0x0804_8000, 0x0804_8000, length, length, 5, 0x1000] {
        file.extend_from_slice(&u32::to_le_bytes(word));
    }
    file.extend_from_slice(code);
    file
}

/// `mov eax, 60; xor edi, edi; syscall`: `exit(0)`, x86-64's own call.
const EXIT_OF_64_BITS: &[u8] = &[0xb8, 0x3c, 0, 0, 0, 0x31, 0xff, 0x0f, 0x05];
/// `mov eax, 0x40000027; syscall`: `getpid` through x32's ABI, its number
/// with x32's bit.
const GETPID_OF_X32: &[u8] = &[0xb8, 0x27, 0, 0, 0x40, 0x0f, 0x05];
/// `mov eax, 1; xor ebx, ebx; int 0x80`: `exit(0)`, 32-bit x86's call.
const EXIT_OF_32_BITS: &[u8] = &[0xb8, 1, 0, 0, 0, 0x31, 0xdb, 0xcd, 0x80];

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
        let out = std::process::Command::new(this_binary())
            .args([PARENT, layers])
            .env_clear()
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
        // Gone, or a zombie its new parent has yet to wait for.
        let ended = || {
            std::fs::read_to_string(format!("/proc/{raw}/stat")).map_or(true, |stat| {
                stat.rsplit_once(") ")
                    .is_some_and(|(_, rest)| rest.starts_with('Z'))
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
    let (said, _) = run(&["privileges", "spin", "3"], &[]);
    if said.as_deref() != Some("ok") {
        return Err(format!("the control without the limit said {said:?}").into());
    }
    Ok(())
}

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

/// The layers' time in `runs` probes, each in nanoseconds, sorted.
fn layered(runs: usize) -> Vec<u128> {
    let mut times: Vec<u128> = (0..runs)
        .map(|_| {
            let (said, _) = run(&["all", "budget"], &[]);
            said.as_deref()
                .and_then(|said| said.strip_prefix("ok "))
                .and_then(|nanoseconds| nanoseconds.parse().ok())
                .unwrap_or_else(|| panic!("the budget's probe said {said:?}"))
        })
        .collect();
    times.sort_unstable();
    times
}

fn the_layers_are_laid_within_the_start_budget() -> Result<(), Failed> {
    // SE-3's percentile, the 95th, of 40 runs: the two slowest, which a
    // busy scheduler may delay, do not decide (measurement 0128 found the
    // slowest of 300 at a tenth of the budget).
    let times = layered(40);
    let at_95 = times[times.len() * 95 / 100 - 1];
    if at_95 <= BUDGET_NANOSECONDS {
        Ok(())
    } else {
        Err(format!("the layers took {at_95} ns at the 95th percentile of {times:?}").into())
    }
}

fn the_start_budget_measured() {
    let times = layered(300);
    let at = |share: usize| times[(times.len() * share / 100).min(times.len() - 1)];
    let mut starts: Vec<u128> = (0..300)
        .map(|_| {
            let started = Instant::now();
            let mut probe = Probe::start(&["all", "budget"], &[]);
            let _ = probe.said();
            let took = started.elapsed().as_nanos();
            let _ = probe.helper.end();
            took
        })
        .collect();
    starts.sort_unstable();
    let start_at = |share: usize| starts[(starts.len() * share / 100).min(starts.len() - 1)];
    println!(
        "layers: p50 {} p95 {} p99 {} max {} ns; started to its first word: p50 {} p95 {} p99 {} ns",
        at(50),
        at(95),
        at(99),
        times[times.len() - 1],
        start_at(50),
        start_at(95),
        start_at(99),
    );
}
