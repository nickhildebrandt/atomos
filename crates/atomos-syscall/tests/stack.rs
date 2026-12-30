// SPDX-License-Identifier: MIT OR Apache-2.0

//! The stack limit a process lowers for itself (`Resource::Stack`) bounds
//! its main thread: what the fuzz workspace's harness runs every input on
//! (CONTRIBUTING.md §7, C-FUZZ-1; measurement 0249).
//!
//! The probe is this test binary, started again: its `main` lowers its own
//! limit before anything else, as the harness does, and recurses as deep
//! as it is told on the main thread -- where libtest would have run it on a
//! thread of its own, whose stack the limit does not bound.

use std::os::unix::process::ExitStatusExt as _;
use std::process::{ExitCode, ExitStatus};

use atomos_syscall_process::limit::{Resource, Rlimit, setrlimit};
use atomos_test_harness::{Failed, Threads, Trial};

/// The first argument that makes this binary the probe.
const PROBE: &str = "--probe";

/// The limit the probe lowers its stack to: the fuzz workspace's.
const LIMIT: u64 = 512 << 10;

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    if arguments.get(1).map(String::as_str) == Some(PROBE) {
        probe(&arguments[2..]);
    }
    let tests = vec![Trial::test(
        "a_recursion_within_the_lowered_limit_passes_and_one_beyond_it_ends_the_program",
        a_recursion_within_the_lowered_limit_passes_and_one_beyond_it_ends_the_program,
    )];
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

/// The probe run as `how`, through `kibibytes`.
fn probed(how: &str, kibibytes: u64) -> Result<ExitStatus, Failed> {
    let program = std::env::current_exe()
        .map_err(|error| format!("this binary: {}", atomos_error::said(&error)))?;
    atomos_testkit::run::command(program)
        .args([PROBE, how, &kibibytes.to_string()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map_err(|error| format!("the probe does not start: {}", atomos_error::said(&error)).into())
}

/// Verifies: REQ-CI-609, C-FUZZ-1. Technique: a recursion on each side of
/// the lowered limit -- a kibibyte a level for a quarter of it, which an
/// unoptimised build's frames take at least twice over (half of it ends
/// the program there), and for twice it -- and the deeper one unlimited
/// as the control. Oracle: setrlimit(2) and the kernel's growth
/// of a main thread's stack -- the recursion within the limit passes; the
/// one of twice the limit ends the program with `SIGSEGV`, while under the
/// default limit, which holds it, it passes.
fn a_recursion_within_the_lowered_limit_passes_and_one_beyond_it_ends_the_program()
-> Result<(), Failed> {
    let within = LIMIT / 4 / 1024;
    let beyond = 2 * LIMIT / 1024;
    let passed = probed("limited", within)?;
    if !passed.success() {
        return Err(format!("{within} KiB within the limit: {passed}").into());
    }
    let ended = probed("limited", beyond)?;
    if ended.signal() != Some(libc::SIGSEGV) {
        return Err(format!("{beyond} KiB beyond the limit: {ended}, not SIGSEGV").into());
    }
    let control = probed("unlimited", beyond)?;
    if !control.success() {
        return Err(format!("{beyond} KiB under the default limit: {control}").into());
    }
    Ok(())
}
