// SPDX-License-Identifier: Apache-2.0

//! A program action confined as the build sandbox confines one (roadmap
//! M15.93), and what it can no longer do.
//!
//! The action is this test binary itself, started as the probe: its
//! `main` lays the layers it is told -- each of `limits`, `privileges`,
//! `access` and `calls`, or `all` -- with the places it may write, does
//! what it is told, and ends with what came of it as its status: nought,
//! an error's number, or `128` and a signal's. What it is told to run is a
//! program of a few instructions ([`atomos_testkit_programs::machine_code`]) that
//! makes one system call and ends with its answer. Each breaker runs an
//! attack under every layer and, as its control, under every other layer
//! but the one that refuses it, where the attack is not refused so: the
//! layer is what refuses it, not the probe.

mod common;

use std::ffi::OsStr;
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_confinement::launch::{Helper, Program};
use atomos_confinement::program::{
    self, LEFT_TO_THE_KERNEL, Limits, denied, deny_system_calls, limit_resources, restrict_access,
};
use atomos_syscall::fs::{CWD, FileType, Mode};
use atomos_syscall::process::ChildStatus;
use atomos_syscall::seccomp::SystemCall;
use atomos_syscall_process::limit::Resource;
use atomos_test_harness::{Failed, Threads, Trial};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;
use atomos_testkit_programs::machine_code::{
    EXIT_OF_32_BITS, EXIT_OF_64_BITS, GETPID_OF_X32, UNSUPPORTED, calling, pausing,
    program_of_32_bits, program_of_64_bits,
};

use common::this_binary;

/// The first argument that makes this binary the probe.
const PROBE: &str = "action";

/// What the probe ends with where a layer could not be laid: `EX_SOFTWARE`.
const UNLAID: i32 = 70;

/// The probe's limits: a quarter of a gibibyte of data, a file of four
/// kibibytes, and as many processes as its user may have -- a test's
/// machine runs many, which a lower bound would count against it.
fn limits() -> Limits {
    let processes = atomos_syscall_process::limit::getrlimit(Resource::Processes)
        .ok()
        .and_then(|limit| limit.maximum)
        .unwrap_or(1 << 20)
        .min(1 << 20);
    Limits {
        data: 256 << 20,
        file_size: 4096,
        processes,
        descriptors: atomos_syscall_process::limit::Rlimit {
            current: Some(1024),
            maximum: Some(1024),
        },
        stack: atomos_syscall_process::limit::Rlimit {
            current: Some(8 << 20),
            maximum: Some(8 << 20),
        },
    }
}

/// A trial: its function, which fails with why.
type Check = fn() -> Result<(), Failed>;

/// The trials, each named for the function it runs.
const CHECKS: [(&str, Check); 10] = [
    (
        "every_denied_call_is_answered_unsupported_and_without_the_filter_the_kernel_answers_it",
        every_denied_call_is_answered_unsupported_and_without_the_filter_the_kernel_answers_it,
    ),
    (
        "the_calls_left_to_the_kernel_run_under_the_filter",
        the_calls_left_to_the_kernel_run_under_the_filter,
    ),
    (
        "a_call_past_the_floor_kernel_is_answered_unsupported_and_the_floor_s_own_run",
        a_call_past_the_floor_kernel_is_answered_unsupported_and_the_floor_s_own_run,
    ),
    (
        "a_socket_of_the_loopback_s_families_is_made_and_of_any_other_refused",
        a_socket_of_the_loopback_s_families_is_made_and_of_any_other_refused,
    ),
    (
        "the_filter_ends_a_program_at_an_x32_call_or_another_architecture_s",
        the_filter_ends_a_program_at_an_x32_call_or_another_architecture_s,
    ),
    (
        "landlock_lets_the_action_write_where_it_may_and_nowhere_else_and_read_and_run_everywhere",
        landlock_lets_the_action_write_where_it_may_and_nowhere_else_and_read_and_run_everywhere,
    ),
    (
        "landlock_lets_no_device_be_made_and_without_it_the_kernel_refuses_it_its_own_way",
        landlock_lets_no_device_be_made_and_without_it_the_kernel_refuses_it_its_own_way,
    ),
    (
        "a_place_reached_by_a_link_is_refused_and_the_action_never_runs",
        a_place_reached_by_a_link_is_refused_and_the_action_never_runs,
    ),
    (
        "a_file_grows_to_its_limit_and_no_further_and_memory_is_given_to_its_limit",
        a_file_grows_to_its_limit_and_no_further_and_memory_is_given_to_its_limit,
    ),
    (
        "the_processes_of_an_action_stop_at_their_limit_and_without_it_go_on",
        the_processes_of_an_action_stop_at_their_limit_and_without_it_go_on,
    ),
];

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    if arguments.get(1).map(String::as_str) == Some(PROBE) {
        std::process::exit(act(&arguments[2..]));
    }
    let tests: Vec<Trial> = CHECKS
        .into_iter()
        .map(|(name, check)| Trial::test(name, check))
        .collect();
    atomos_test_harness::main(Threads::Asked, |_| tests)
}

// ---------------------------------------------------------------------------
// The probe: a program action, in this binary.
// ---------------------------------------------------------------------------

/// The probe: `arguments` are its layers, the place it may write, what to
/// do and what that needs. Its status says what came of it.
#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "the probe says why a layer could not be laid on its standard error, which its test reads (CONTRIBUTING.md §6b)"
)]
fn act(arguments: &[String]) -> i32 {
    let argument = |index: usize| arguments.get(index).map_or("", String::as_str);
    let (layers, writable, verb) = (argument(0), Path::new(argument(1)), argument(2));
    let mut limits = limits();
    if verb == "processes" {
        // A user namespace of its own, whose processes of its user are
        // this one alone: a bound the test can count to.
        if atomos_syscall_process::thread::unshare(
            atomos_syscall_process::thread::UnshareFlags::NEWUSER,
        )
        .is_err()
        {
            return 90;
        }
        limits.processes = argument(3).parse().unwrap_or(1);
    }
    if let Err(error) = lay_program_action(layers, &limits, writable) {
        eprintln!("{}", atomos_error::said(&error));
        return UNLAID;
    }
    let path = Path::new(argument(3));
    let errno = |result: std::io::Result<()>| {
        result.map_or_else(|error| error.raw_os_error().unwrap_or(255), |()| 0)
    };
    match verb {
        "run" => ran(path),
        "write" => errno(std::fs::write(
            path,
            vec![0; argument(4).parse().unwrap_or(0)],
        )),
        "read" => errno(std::fs::read(path).map(drop)),
        "fifo" | "device" => {
            let (kind, device) = if verb == "fifo" {
                (FileType::Fifo, 0)
            } else {
                // /dev/null's numbers, 1:3.
                (FileType::CharacterDevice, 0x103)
            };
            errno(
                atomos_syscall::fs::mknodat(CWD, path, kind, Mode::from_raw_mode(0o600), device)
                    .map_err(std::io::Error::from),
            )
        }
        "memory" => {
            // The pages of data this process holds already, proc(5)'s
            // `VmData` in KiB, and the room the limit leaves beside them.
            let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
            let held = status
                .lines()
                .find_map(|line| line.strip_prefix("VmData:"))
                .and_then(|kib| kib.trim().trim_end_matches("kB").trim().parse::<u64>().ok())
                .unwrap_or(0)
                / 4;
            let room = (limits.data / 4096).saturating_sub(held) * 4096;
            // glibc maps a request this large on its own, its size and a
            // header of 16 bytes rounded up to pages: 32 bytes less than the
            // room fills it to the page; the room itself is one page past.
            let bytes = if argument(3) == "past" {
                room
            } else {
                room - 32
            };
            let bytes = usize::try_from(bytes).unwrap_or(usize::MAX);
            // ENOMEM, as the kernel refuses the mapping past the limit.
            i32::from(Vec::<u8>::new().try_reserve_exact(bytes).is_err()) * 12
        }
        "processes" => spawned(Path::new(argument(4)), argument(5).parse().unwrap_or(0)),
        _ => 91,
    }
}

/// The layers named, laid in their order: `all`, or some of `limits`,
/// `privileges`, `access` and `calls`.
fn lay_program_action(
    layers: &str,
    limits: &Limits,
    writable: &Path,
) -> Result<(), atomos_confinement::layers::Error> {
    if layers == "all" {
        return program::confine(&program::Profile {
            limits: *limits,
            writable: &[writable],
            answered: &[],
        })
        .map(drop);
    }
    let named: Vec<&str> = layers.split(',').collect();
    if named.contains(&"limits") {
        limit_resources(limits)?;
    }
    if named.contains(&"privileges") {
        atomos_confinement::layers::forbid_privileges()?;
    }
    if named.contains(&"access") {
        restrict_access(&[writable])?;
    }
    if named.contains(&"calls") {
        deny_system_calls(&[])?;
    }
    Ok(())
}

/// `path` run, as a program action runs its programs, and waited for: its
/// exit status, or `128` and the signal that ended it.
#[expect(
    clippy::disallowed_methods,
    reason = "a program action's program, run as the launcher runs it: no helper of a desktop program (decision 0350)"
)]
fn ran(path: &Path) -> i32 {
    let Ok(mut started) = Helper::start(&Program {
        path,
        arguments: &[],
        descriptors: &[],
        environment: &[],
    }) else {
        return 92;
    };
    match started.wait_within(Timeout::Answer.duration()) {
        Ok(Some(ChildStatus::Exited(code))) => code,
        Ok(Some(ChildStatus::Killed(signal) | ChildStatus::Dumped(signal))) => {
            128 + signal.as_raw()
        }
        _ => 93,
    }
}

/// How many of `attempts` processes of `path` were started and held at
/// once before one could not be.
#[expect(
    clippy::disallowed_methods,
    reason = "a program action's program, run as the launcher runs it: no helper of a desktop program (decision 0350)"
)]
fn spawned(path: &Path, attempts: usize) -> i32 {
    let mut held = Vec::new();
    while held.len() < attempts {
        match Helper::start(&Program {
            path,
            arguments: &[],
            descriptors: &[],
            environment: &[],
        }) {
            Ok(helper) => held.push(helper),
            Err(_) => break,
        }
    }
    // Each ended as it is dropped.
    i32::try_from(held.len()).unwrap_or(i32::MAX)
}

// ---------------------------------------------------------------------------
// The test's side.
// ---------------------------------------------------------------------------

/// The test's directory: `writable`, where the action may write;
/// `elsewhere`, where it may not; and `programs`, where its programs lie.
struct Places {
    _directory: tempfile::TempDir,
    writable: PathBuf,
    elsewhere: PathBuf,
    programs: PathBuf,
}

impl Places {
    fn new() -> Self {
        let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
        let [writable, elsewhere, programs] =
            ["writable", "elsewhere", "programs"].map(|name| directory.path().join(name));
        for place in [&writable, &elsewhere, &programs] {
            std::fs::create_dir(place).expect("made");
        }
        Self {
            _directory: directory,
            writable,
            elsewhere,
            programs,
        }
    }

    /// A program of `contents` in the programs' place, by its path.
    fn program(&self, name: &str, contents: Vec<u8>) -> PathBuf {
        let path = self.programs.join(name);
        atomos_testkit_programs::executable::write(&path, contents, 0o755);
        path
    }

    /// The probe under `layers`, told `verb` with `rest`: its status and
    /// what it said.
    fn probe(&self, layers: &str, verb: &str, rest: &[&OsStr]) -> (i32, String) {
        let output = Run::new(this_binary())
            .args(
                [
                    OsStr::new(PROBE),
                    OsStr::new(layers),
                    self.writable.as_os_str(),
                    OsStr::new(verb),
                ]
                .into_iter()
                .chain(rest.iter().copied()),
            )
            .timeout(Timeout::Answer)
            .output()
            .expect("the probe ran");
        (
            // Ended by a signal, as a shell says it: 128 and its number.
            output
                .status
                .code()
                .or_else(|| output.status.signal().map(|signal| 128 + signal))
                .unwrap_or(-1),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    }

    /// The status of `program` run by the probe under `layers`.
    fn ran(&self, layers: &str, program: &Path) -> i32 {
        self.probe(layers, "run", &[program.as_os_str()]).0
    }
}

/// Every layer but the filter.
const BUT_THE_FILTER: &str = "limits,privileges,access";

/// Verifies: REQ-PERM-189. Technique: partition, every member of the denied set. Oracle: the
/// set (`denied`), and seccomp(2): `SECCOMP_RET_ERRNO` with `ENOSYS` makes the call fail
/// unmade; without the filter, the kernel answers it -- with any other number, or with success.
fn every_denied_call_is_answered_unsupported_and_without_the_filter_the_kernel_answers_it()
-> Result<(), Failed> {
    let places = Places::new();
    let mut wrong = Vec::new();
    for (call, _) in denied() {
        // `personality` asked what it is, so that the control changes
        // nothing; every other call with noughts, which each answers with
        // an error of its own or harmlessly.
        let first = if call.word() == "personality" {
            u32::MAX
        } else {
            0
        };
        let program = places.program(call.word(), calling(call.number(), [first, 0, 0]));
        let confined = places.ran("all", &program);
        let control = places.ran(BUT_THE_FILTER, &program);
        if confined != UNSUPPORTED || control == UNSUPPORTED {
            wrong.push(format!(
                "{call}: {confined} under the filter, {control} without it"
            ));
        }
    }
    if wrong.is_empty() {
        Ok(())
    } else {
        Err(wrong.join("\n").into())
    }
}

/// Verifies: REQ-PERM-189. Technique: partition, every member of `LEFT_TO_THE_KERNEL`. Oracle:
/// the filter answers none of them, so none ends as unsupported -- each the kernel answers,
/// here with an error of its own for its noughts.
fn the_calls_left_to_the_kernel_run_under_the_filter() -> Result<(), Failed> {
    let places = Places::new();
    let mut wrong = Vec::new();
    for &(name, _) in LEFT_TO_THE_KERNEL {
        let call: SystemCall = name.parse().expect("a call the kernel knows");
        let program = places.program(name, calling(call.number(), [0, 0, 0]));
        let confined = places.ran("all", &program);
        if confined == UNSUPPORTED {
            wrong.push(format!("{name} is answered by the filter"));
        }
    }
    if wrong.is_empty() {
        Ok(())
    } else {
        Err(wrong.join("\n").into())
    }
}

/// `uretprobe`'s number on x86-64, which a kernel that has it runs before
/// any seccomp filter sees it.
const URETPROBE: u32 = 335;

/// Verifies: REQ-BUILD-720 (roadmap M24.72, the floor kernel's calls).
/// Technique: boundary -- the first and last number of each range
/// past the floor's table, and the calls on either side of a range.
/// Oracle: the floor's table (Linux 6.6's `syscall_64.tbl`, Q-308): a number
/// it has no call of is answered `ENOSYS` under the filter, whatever this
/// machine's kernel has there -- `mseal`, 462, among them; the floor's own
/// calls by the gaps, `rseq` (334, the last before the first),
/// `pidfd_send_signal` (424, the first after it) and `futex_waitv` (449),
/// the kernel answers, never the filter. `uretprobe` (335), which a kernel
/// that has it runs before any filter sees it, is left out: its gap is
/// tried from 336.
fn a_call_past_the_floor_kernel_is_answered_unsupported_and_the_floor_s_own_run()
-> Result<(), Failed> {
    let places = Places::new();
    let mut wrong = Vec::new();
    for (first, past) in program::past_the_floor() {
        // `uretprobe` on a kernel that has it: seccomp passes it through,
        // and called outside a uprobe it ends its caller by `SIGILL`
        // (measured on Linux 6.12.122).
        let first = if first == URETPROBE { first + 1 } else { first };
        for number in [first, past - 1] {
            let program = places.program(&format!("past-{number}"), calling(number, [0, 0, 0]));
            let confined = places.ran("all", &program);
            if confined != UNSUPPORTED {
                wrong.push(format!("{number}: {confined} under the filter"));
            }
        }
    }
    for name in ["rseq", "pidfd_send_signal", "futex_waitv"] {
        let call: SystemCall = name.parse().expect("a call of the floor");
        // `pidfd_send_signal` of descriptor nought -- the probe's standard
        // input, no pidfd -- is the kernel's `EBADF`; `rseq` and
        // `futex_waitv` of nothing its `EINVAL`.
        let program = places.program(name, calling(call.number(), [0, 0, 0]));
        let confined = places.ran("all", &program);
        if confined == UNSUPPORTED {
            wrong.push(format!("{name} is answered by the filter"));
        }
    }
    if wrong.is_empty() {
        Ok(())
    } else {
        Err(wrong.join("\n").into())
    }
}

/// Verifies: REQ-PERM-189. Technique: partition of families, of netlink's protocols, and of
/// the two calls. Oracle: socket(2), socketpair(2) and netlink(7): a socket made is never
/// refused; a family refused is answered `EAFNOSUPPORT` and a netlink protocol
/// `EPROTONOSUPPORT`, as by a kernel built without it, where the kernel itself answers otherwise.
fn a_socket_of_the_loopback_s_families_is_made_and_of_any_other_refused() -> Result<(), Failed> {
    // socket(2)'s answers of a kernel without the family, and without the
    // protocol: what shadow's `groupadd` goes on from without its audit.
    const NO_FAMILY: i32 = 97;
    const NO_PROTOCOL: i32 = 93;
    let places = Places::new();
    // (what, family, type, protocol)
    let made: [(&str, u32, u32, u32); 4] = [
        ("unix", 1, 1, 0),
        ("inet", 2, 2, 0),
        ("inet6", 10, 2, 0),
        ("netlink-route", 16, 3, 0),
    ];
    // (what, family, type, protocol, the filter's answer)
    let refused: [(&str, u32, u32, u32, i32); 5] = [
        ("packet", 17, 3, 0, NO_FAMILY),
        ("alg", 38, 5, 0, NO_FAMILY),
        ("netlink-audit", 16, 3, 9, NO_PROTOCOL),
        ("netlink-netfilter", 16, 3, 12, NO_PROTOCOL),
        ("netlink-uevent", 16, 3, 15, NO_PROTOCOL),
    ];
    let socket: SystemCall = "socket".parse().expect("known");
    // `socketpair` makes its two by the family's own code as `socket`
    // makes one, and is held to the same families; its fourth argument,
    // nought, makes a pair the family can make fail as `EFAULT`, after the
    // filter has let it through.
    let pair: SystemCall = "socketpair".parse().expect("known");
    let mut wrong = Vec::new();
    for call in [socket, pair] {
        for (what, family, kind, protocol) in made {
            let what = format!("{call}-{what}");
            let program = places.program(&what, calling(call.number(), [family, kind, protocol]));
            let confined = places.ran("all", &program);
            if [UNSUPPORTED, NO_FAMILY, NO_PROTOCOL].contains(&confined) {
                wrong.push(format!("{what} is refused: {confined}"));
            }
        }
        for (what, family, kind, protocol, answer) in refused {
            let what = format!("{call}-{what}");
            let program = places.program(&what, calling(call.number(), [family, kind, protocol]));
            let confined = places.ran("all", &program);
            let control = places.ran(BUT_THE_FILTER, &program);
            if confined != answer || control == answer {
                wrong.push(format!(
                    "{what}: {confined} under the filter, {control} without it, not {answer}"
                ));
            }
        }
    }
    if wrong.is_empty() {
        Ok(())
    } else {
        Err(wrong.join("\n").into())
    }
}

/// Verifies: SC-12, REQ-PERM-189. Technique: partition of ABIs -- a call
/// through another is never read by the numbers of x86-64's. Oracle: seccomp(2), `SECCOMP_RET_KILL_PROCESS` ends
/// the process by `SIGSYS`.
fn the_filter_ends_a_program_at_an_x32_call_or_another_architecture_s() -> Result<(), Failed> {
    let places = Places::new();
    let own = places.program("own", program_of_64_bits(EXIT_OF_64_BITS));
    let x32 = places.program(
        "x32",
        program_of_64_bits(&[GETPID_OF_X32, EXIT_OF_64_BITS].concat()),
    );
    let foreign = places.program("foreign", program_of_32_bits(EXIT_OF_32_BITS));
    // SIGSYS, 31.
    let ended = 128 + 31;
    let said = [
        ("own", places.ran("all", &own), 0),
        ("x32", places.ran("all", &x32), ended),
        ("foreign", places.ran("all", &foreign), ended),
    ];
    let wrong: Vec<String> = said
        .into_iter()
        .filter(|&(_, status, wanted)| status != wanted)
        .map(|(what, status, wanted)| format!("{what}: {status}, not {wanted}"))
        .collect();
    if wrong.is_empty() {
        Ok(())
    } else {
        Err(wrong.join("\n").into())
    }
}

/// `EACCES`, Landlock's refusal.
const REFUSED: i32 = 13;

/// Verifies: REQ-PERM-188. Technique: partition of places -- beneath the writable place, beside
/// it -- and of acts -- writing, making a named pipe, reading, running. Oracle: landlock(7),
/// rules of a file hierarchy; the control without the domain writes beside it.
fn landlock_lets_the_action_write_where_it_may_and_nowhere_else_and_read_and_run_everywhere()
-> Result<(), Failed> {
    let places = Places::new();
    std::fs::write(places.elsewhere.join("there"), "there").expect("written");
    let beneath = places.writable.join("file");
    let beside = places.elsewhere.join("file");
    let program = places.program("own", program_of_64_bits(EXIT_OF_64_BITS));
    let at = |path: &Path| path.as_os_str().to_owned();
    let said = [
        (
            "a write beneath",
            places
                .probe("all", "write", &[&at(&beneath), OsStr::new("16")])
                .0,
            0,
        ),
        (
            "a write beside",
            places
                .probe("all", "write", &[&at(&beside), OsStr::new("16")])
                .0,
            REFUSED,
        ),
        (
            "a write beside, without the domain",
            places
                .probe(
                    "limits,privileges,calls",
                    "write",
                    &[&at(&beside), OsStr::new("16")],
                )
                .0,
            0,
        ),
        (
            "a named pipe beneath",
            places
                .probe("all", "fifo", &[&at(&places.writable.join("pipe"))])
                .0,
            0,
        ),
        (
            "a named pipe beside",
            places
                .probe("all", "fifo", &[&at(&places.elsewhere.join("pipe"))])
                .0,
            REFUSED,
        ),
        (
            "a read beside",
            places
                .probe("all", "read", &[&at(&places.elsewhere.join("there"))])
                .0,
            0,
        ),
        ("a program run beside", places.ran("all", &program), 0),
    ];
    let wrong: Vec<String> = said
        .into_iter()
        .filter(|&(_, status, wanted)| status != wanted)
        .map(|(what, status, wanted)| format!("{what}: {status}, not {wanted}"))
        .collect();
    if wrong.is_empty() {
        Ok(())
    } else {
        Err(wrong.join("\n").into())
    }
}

/// Verifies: REQ-PERM-188. Technique: fault-injection, a breaker and its control. Oracle: landlock(7) refuses
/// `MAKE_CHAR` with `EACCES`, where no rule grants it; without the domain the kernel's own
/// check refuses an unprivileged process with `EPERM`.
fn landlock_lets_no_device_be_made_and_without_it_the_kernel_refuses_it_its_own_way()
-> Result<(), Failed> {
    let places = Places::new();
    let device = places.writable.join("null");
    let confined = places.probe("all", "device", &[device.as_os_str()]).0;
    let control = places
        .probe("limits,privileges,calls", "device", &[device.as_os_str()])
        .0;
    // EPERM, 1.
    if confined == REFUSED && control == 1 {
        Ok(())
    } else {
        Err(format!("a device: {confined} confined, {control} without the domain").into())
    }
}

/// Verifies: REQ-PERM-188. Technique: fault-injection. Oracle: the rule's place is opened without
/// following a link at its end; a link is no directory to grant beneath, and the action is
/// refused before it runs anything.
fn a_place_reached_by_a_link_is_refused_and_the_action_never_runs() -> Result<(), Failed> {
    let places = Places::new();
    let link = places.elsewhere.join("link");
    std::os::unix::fs::symlink(&places.writable, &link).expect("a link");
    let output = Run::new(this_binary())
        .args([
            OsStr::new(PROBE),
            OsStr::new("all"),
            link.as_os_str(),
            OsStr::new("read"),
            OsStr::new("/etc/hostname"),
        ])
        .timeout(Timeout::Answer)
        .output()
        .expect("the probe ran");
    let said = String::from_utf8_lossy(&output.stderr);
    if output.status.code() == Some(UNLAID)
        && said.contains("the Landlock domain could not grant its rights beneath")
    {
        Ok(())
    } else {
        Err(format!("{:?}: {said}", output.status).into())
    }
}

/// Verifies: REQ-PERM-187. Technique: boundary -- at the limit, and one past it: a byte of a
/// file, a page of data beside what the process holds. Oracle: setrlimit(2): `RLIMIT_FSIZE`
/// ends a write past it by `SIGXFSZ`, `RLIMIT_DATA` refuses a mapping past it with `ENOMEM`;
/// without the limits both succeed.
fn a_file_grows_to_its_limit_and_no_further_and_memory_is_given_to_its_limit() -> Result<(), Failed>
{
    let places = Places::new();
    let file = places.writable.join("grown");
    let write = |layers: &str, bytes: &str| {
        places
            .probe(layers, "write", &[file.as_os_str(), OsStr::new(bytes)])
            .0
    };
    let memory = |layers: &str, at: &str| places.probe(layers, "memory", &[OsStr::new(at)]).0;
    // SIGXFSZ, 25; ENOMEM, 12.
    let said = [
        ("a file at its limit", write("all", "4096"), 0),
        ("a file past its limit", write("all", "4097"), 128 + 25),
        (
            "a file past it, without the limits",
            write("privileges,access,calls", "4097"),
            0,
        ),
        ("data to its limit", memory("all", "at"), 0),
        ("data a page past its limit", memory("all", "past"), 12),
        (
            "data past it, without the limits",
            memory("privileges,access,calls", "past"),
            0,
        ),
    ];
    let wrong: Vec<String> = said
        .into_iter()
        .filter(|&(_, status, wanted)| status != wanted)
        .map(|(what, status, wanted)| format!("{what}: {status}, not {wanted}"))
        .collect();
    if wrong.is_empty() {
        Ok(())
    } else {
        Err(wrong.join("\n").into())
    }
}

/// Verifies: REQ-PERM-187. Technique: boundary -- the limit's processes held, the next one
/// refused. Oracle: setrlimit(2), `RLIMIT_NPROC` counts the processes of the user in its user
/// namespace -- here the probe's own, the probe the first of them -- and a `fork` past it
/// fails.
fn the_processes_of_an_action_stop_at_their_limit_and_without_it_go_on() -> Result<(), Failed> {
    let places = Places::new();
    let pausing = places.program("pausing", pausing());
    let count = |layers: &str, limit: &str| {
        places
            .probe(
                layers,
                "processes",
                &[OsStr::new(limit), pausing.as_os_str(), OsStr::new("8")],
            )
            .0
    };
    // The probe and the thread its helpers are started from are two of
    // the limit's: a limit of four holds two programs, one of two none.
    let said = [
        ("a limit of four", count("all", "4"), 2),
        ("a limit of two", count("all", "2"), 0),
        ("no limit", count("privileges,access,calls", "4"), 8),
    ];
    let wrong: Vec<String> = said
        .into_iter()
        .filter(|&(_, status, wanted)| status != wanted)
        .map(|(what, status, wanted)| format!("{what}: {status}, not {wanted}"))
        .collect();
    if wrong.is_empty() {
        Ok(())
    } else {
        Err(wrong.join("\n").into())
    }
}
