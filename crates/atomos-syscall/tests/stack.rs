// SPDX-License-Identifier: MIT OR Apache-2.0

//! The stack limit a process lowers for itself (`Resource::Stack`) bounds
//! its main thread: what the fuzz workspace's harness runs every input on
//! (CONTRIBUTING.md §7, C-FUZZ-1; measurement 0249).
//!
//! The probe is this test binary, started again: its `main` lowers its own
//! limit before anything else, as the harness does, and recurses as deep
//! as it is told on the main thread -- where libtest would have run it on a
//! thread of its own, whose stack the limit does not bound.
//!
//! The sanitizers' jobs run this test built for each sanitizer's target
//! (decision 0259 §10), whose runtime takes the kernel's `SIGSEGV` for its
//! own by default (`handle_segv=1`), reports a `stack-overflow` and exits
//! -- 1 under AddressSanitizer, 66 under ThreadSanitizer (measured on
//! atomos-build10, 2026-12-31): the overflow the test asserts would be a
//! find and the test red there by construction (assurance-r4-2). The probe
//! that overflows on purpose is started with `handle_segv=0` added to each
//! runtime's options it inherits ([`RUNTIMES`]), so that it ends by the
//! kernel's signal under a sanitizer as elsewhere, every other check of the
//! runtime still on; a build without a runtime reads no such variable.

use std::ffi::OsString;
use std::os::unix::process::ExitStatusExt as _;
use std::process::{ExitCode, ExitStatus};

use atomos_syscall_process::limit::{Resource, Rlimit, setrlimit};
use atomos_test_harness::{Failed, Threads, Trial};

/// The first argument that makes this binary the probe.
const PROBE: &str = "--probe";

/// The limit the probe lowers its stack to: the fuzz workspace's.
const LIMIT: u64 = 512 << 10;

/// The variables AddressSanitizer's and ThreadSanitizer's runtimes read
/// their options from, as the sanitizers' jobs hand them on
/// (`atomos_ci::sanitizers::selection::Sanitizer::options`).
const RUNTIMES: [&str; 2] = ["ASAN_OPTIONS", "TSAN_OPTIONS"];

/// The runtime's option that leaves `SIGSEGV` to the program and the
/// kernel: a later option overrides an earlier one of the same name.
const SIGNAL_LEFT: &str = "handle_segv=0";

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    if arguments.get(1).map(String::as_str) == Some(PROBE) {
        probe(&arguments[2..]);
    }
    let tests = vec![
        Trial::test(
            "a_recursion_within_the_lowered_limit_passes_and_one_beyond_it_ends_the_program",
            a_recursion_within_the_lowered_limit_passes_and_one_beyond_it_ends_the_program,
        ),
        Trial::test(
            "the_overflowing_probe_leaves_the_signal_to_the_kernel_after_the_inherited_options",
            the_overflowing_probe_leaves_the_signal_to_the_kernel_after_the_inherited_options,
        ),
    ];
    atomos_test_harness::main(Threads::Asked, |_| tests)
}

/// A recursion of `levels`, each holding a kibibyte on the stack.
fn descend(levels: u64) -> u8 {
    let frame = std::hint::black_box([0u8; 1024]);
    if levels == 0 {
        frame[0]
    } else {
        descend(levels - 1).wrapping_add(frame[1023])
    }
}

/// The probe's work: `arguments` are `limited` or `unlimited`, and the
/// kibibytes to recurse through. Exits 0 where the recursion ended, 2
/// where the limit could not be set or the arguments not read.
fn probe(arguments: &[String]) -> ! {
    let (Some(how), Some(Ok(kibibytes))) = (
        arguments.first(),
        arguments.get(1).map(|kibibytes| kibibytes.parse::<u64>()),
    ) else {
        std::process::exit(2);
    };
    if how == "limited" {
        let limit = Rlimit {
            current: Some(LIMIT),
            maximum: Some(LIMIT),
        };
        if setrlimit(Resource::Stack, limit).is_err() {
            std::process::exit(2);
        }
    }
    std::hint::black_box(descend(kibibytes));
    std::process::exit(0);
}

/// The probe run as `how`, through `kibibytes`; `overflowing` where it
/// is to end by the kernel's `SIGSEGV`, which each sanitizer's runtime is
/// told to leave to it ([`options`]).
fn probed(how: &str, kibibytes: u64, overflowing: bool) -> Result<ExitStatus, Failed> {
    let program = std::env::current_exe()
        .map_err(|error| format!("this binary: {}", atomos_error::said(&error)))?;
    let mut command = atomos_testkit::run::command(program);
    if overflowing {
        for runtime in RUNTIMES {
            command.env(runtime, options(std::env::var_os(runtime)));
        }
    }
    command
        .args([PROBE, how, &kibibytes.to_string()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map_err(|error| format!("the probe does not start: {}", atomos_error::said(&error)).into())
}

/// The runtime's options `inherited`, [`SIGNAL_LEFT`] added last.
fn options(inherited: Option<OsString>) -> OsString {
    let mut options = inherited.filter(|options| !options.is_empty()).map_or_else(
        OsString::new,
        |mut options| {
            options.push(":");
            options
        },
    );
    options.push(SIGNAL_LEFT);
    options
}

/// Verifies: REQ-CI-609, REQ-CI-6240, C-FUZZ-1. Technique: a recursion on each side of
/// the lowered limit -- a kibibyte a level for a quarter of it, which an
/// unoptimised build's frames take at least twice over (half of it ends
/// the program there), and for twice it -- and the deeper one unlimited
/// as the control. Oracle: setrlimit(2) and the kernel's growth
/// of a main thread's stack -- the recursion within the limit passes; the
/// one of twice the limit ends the program with `SIGSEGV`, while under the
/// default limit, which holds it, it passes. So in every build: under a
/// sanitizer the overflowing probe leaves the signal to the kernel, and the
/// others keep every option the job gave (assurance-r4-2). Escape: ESC-61.
fn a_recursion_within_the_lowered_limit_passes_and_one_beyond_it_ends_the_program()
-> Result<(), Failed> {
    let within = LIMIT / 4 / 1024;
    let beyond = 2 * LIMIT / 1024;
    let passed = probed("limited", within, false)?;
    if !passed.success() {
        return Err(format!("{within} KiB within the limit: {passed}").into());
    }
    let ended = probed("limited", beyond, true)?;
    if ended.signal() != Some(libc::SIGSEGV) {
        return Err(format!("{beyond} KiB beyond the limit: {ended}, not SIGSEGV").into());
    }
    let control = probed("unlimited", beyond, false)?;
    if !control.success() {
        return Err(format!("{beyond} KiB under the default limit: {control}").into());
    }
    Ok(())
}

/// Verifies: REQ-CI-6240. Technique: equivalence partitioning
/// of the options inherited: none, empty, the job's. Oracle: the runtime's
/// flag parser, which reads `:`-separated options in order, a later one
/// overriding an earlier one -- `handle_segv=0` last, after the job's.
/// Escape: ESC-61.
fn the_overflowing_probe_leaves_the_signal_to_the_kernel_after_the_inherited_options()
-> Result<(), Failed> {
    let job = "log_path=/r/atomos-syscall/report:detect_leaks=0:allocator_may_return_null=1";
    for (inherited, expected) in [
        (None, "handle_segv=0".to_owned()),
        (Some(""), "handle_segv=0".to_owned()),
        (Some(job), format!("{job}:handle_segv=0")),
    ] {
        let options = options(inherited.map(OsString::from));
        if options != OsString::from(&expected) {
            return Err(format!("{inherited:?}: {}, not {expected}", options.display()).into());
        }
    }
    Ok(())
}
