// SPDX-License-Identifier: Apache-2.0

//! The one entry point of every fuzz target (CONTRIBUTING.md §7, C-FUZZ-1):
//! each input runs on a stack of [`STACK_BYTES`], the one fixed small stack
//! of the fuzz workspace, whoever runs the target -- AFL in its loop, the
//! `replay` stage, AFL's minimisation, or a person reproducing a crash from
//! standard input. The harness lowers the process's `RLIMIT_STACK` to it
//! before anything else, and the input runs on the main thread, whose
//! stack the kernel grows no further than the limit: a recursion past it
//! ends the target with `SIGSEGV`, in the children AFL's fork server makes
//! as in a run by hand, since the limit is the process's own. The build for
//! AddressSanitizer's target, whose frames are many times larger, has its
//! own, larger size (`STACK_BYTES`), chosen by the build alone: whoever runs
//! that build runs on it.
//!
//! A reader of untrusted input counts its recursion against a bound of its
//! own (C-DEPTH-1). A recursion outside the bound is found only where the
//! stack is smaller than what the input can drive the recursion to: on a
//! main thread of 8 MiB, a template of 10,000 chained `elif` passed AFL,
//! whose input stops at 1 MB, while it ended a program's worker thread of
//! 2 MiB with a stack overflow (archreview-r30, r39). On this stack some
//! 4,000 links end it, a crash AFL saves, while every reader at its bound
//! passes (measurement 0249).
//!
//! The main thread, not a thread of the harness's: a second thread
//! allocates from an arena of the C library's own, which grows and shrinks
//! its heap around executions, and cost a reader that allocates much up to
//! half of AFL's executions (measurement 0249, section 4).

pub mod channel;
pub mod framing;
pub mod peer;
pub mod revocation;
pub mod wayland;

use std::panic::{AssertUnwindSafe, RefUnwindSafe};

use atomos_syscall_process::limit::{Resource, Rlimit, setrlimit};

/// The stack each input runs on, in bytes, the program's arguments and
/// environment at its top among them: the smallest of the usual sizes on
/// which every committed input of every target, and each reader's input at
/// its depth bound, passes in both builds the targets run in -- the
/// instrumented one AFL runs, and the one the `replay` stage runs, built at
/// the optimisation level 1 (`fuzz/Cargo.toml`) so that its frames are
/// near the instrumented build's (measurement 0249; the template engine at
/// its bounds needs 368 KiB replayed and 460 KiB instrumented, 148 calls
/// nested, measurement 0546).
/// AFL's build needs from a third less to a quarter more than the replay's,
/// reader by reader, so a crash AFL saves at the margin is reproduced with
/// AFL's own build.
#[cfg(not(atomos_address_sanitizer))]
pub const STACK_BYTES: usize = 512 << 10;

/// The stack each input runs on in the build for AddressSanitizer's target,
/// which the sanitizers' job runs every committed input in (decision 0259
/// §10), `build.rs` telling it by the target: there the frames are larger
/// than in any other build -- the runtime puts a guard zone around each
/// variable on the stack and gives each its own place, where an optimised
/// build lets variables that are never alive together share one -- the
/// template engine's code generator's by 35 times, 6.1 MiB for a chain of a
/// thousand filters that the replay's build runs in 184 KiB (measurement
/// 0546). The fixed stack above finds a recursion a reader leaves unbounded
/// in the builds AFL and the replay run; this one holds every input at its
/// bound in the sanitizer's, twice over, so that what the job reports is the
/// sanitizer's to find.
#[cfg(atomos_address_sanitizer)]
pub const STACK_BYTES: usize = 16 << 20;

/// Runs `exercise` over each input, on the fixed stack.
pub fn run(exercise: fn(&[u8])) {
    bound(STACK_BYTES);
    entry(exercise);
}

/// Runs `exercise` over each input on a stack of `bytes`: the calculator's
/// alone, until roadmap M0.291's item ends it -- its evaluation's bounds
/// need about 1 MiB, more than [`STACK_BYTES`], and its program evaluates
/// on a thread of `atomos_calculator_model::budget::STACK_BYTES`, so its
/// two targets run on that and no more. The owner table grants it to those
/// two files, and refuses a third caller (C-FUZZ-1); any other reader whose
/// recursion needs more inside its bound lowers the bound.
pub fn run_on(bytes: usize, exercise: fn(&[u8])) {
    bound(bytes);
    entry(exercise);
}

/// Runs `exercise` over each input with what `prepare` made once, on the
/// fixed stack: a key, a context or a schema, made in the process that runs
/// the inputs before its first, so that no later input pays for it -- in
/// AFL's persistent loop each child its fork server forks runs input after
/// input.
///
/// Never before the fork server: memory a process withholds from a fork
/// (`MADV_DONTFORK`) is gone in the child the fork server makes, and state
/// made in it before would fault there at its first touch -- as the keys of
/// `read_kms_request` and `read_edit_journal` did, red only under AFL, once
/// atomos-secret laid every secret in `memfd_secret(2)`'s regions, each
/// withheld from a fork (2026-12-29). A `prepare` that cannot make its
/// state ends the process at the first input, which the fuzz stage's
/// measure of every seed, the `replay` stage and a person reproducing a
/// crash each run before anything else.
pub fn run_with<S: 'static>(prepare: fn() -> S, exercise: fn(&S, &[u8])) {
    bound(STACK_BYTES);
    // A panic aborts under AFL (its hook) and ends the program otherwise;
    // no state is seen after one.
    let state = AssertUnwindSafe(std::cell::OnceCell::new());
    entry(move |data: &[u8]| exercise(state.get_or_init(prepare), data));
}

/// The process's stack limited to `bytes`, soft and hard, so that nothing
/// the target runs raises it again; a limit the process may not set ends
/// it, rather than run an input on another stack.
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn bound(bytes: usize) {
    let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
    let limit = Rlimit {
        current: Some(bytes),
        maximum: Some(bytes),
    };
    if let Err(error) = setrlimit(Resource::Stack, limit) {
        eprintln!(
            "the stack could not be limited to {bytes} bytes: {}",
            atomos_error::said(&error)
        );
        std::process::exit(3);
    }
}

/// Under AFL -- `cargo afl build` sets the configuration -- the loop is
/// AFL's, with its hook that aborts on a panic.
#[cfg(fuzzing)]
#[expect(
    clippy::disallowed_methods,
    reason = "the harness is the one caller of AFL's loop, so that every input runs on the fixed stack (C-FUZZ-1, ci/owners.tsv)"
)]
fn entry(exercise: impl FnMut(&[u8]) + RefUnwindSafe) {
    afl::fuzz(true, exercise);
}

/// Without it, one input from standard input. That is not a fallback: it
/// is how the `replay` stage runs every committed input and how a crash AFL
/// found is reproduced, under a debugger and without the fuzzer, on the
/// same stack:
///
/// ```sh
/// cargo run --manifest-path fuzz/Cargo.toml --bin check_machine < crash
/// ```
///
/// It also means every target is compiled by an ordinary build, so that
/// none rots into something that no longer builds while no fuzzer runs.
#[cfg(not(fuzzing))]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn entry(mut exercise: impl FnMut(&[u8]) + RefUnwindSafe) {
    use std::io::Read as _;
    let mut data = Vec::new();
    if let Err(error) = std::io::stdin().read_to_end(&mut data) {
        eprintln!(
            "the input could not be read from standard input: {}",
            atomos_error::said(&error)
        );
        std::process::exit(3);
    }
    exercise(&data);
}
