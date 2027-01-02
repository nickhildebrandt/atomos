// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/panic.rs`; its crash hook split into functions
//! with tests.
//!
//! What the Shell does when it crashes: the terminal given back (what the
//! reader registered in [`AT_EXIT`]), a message naming the program, and --
//! where a person sits at the terminal -- a wait for Enter, so that the
//! process can be inspected before it ends. A module of its own because
//! the hook is set once, at the program's start, around everything it runs.

use std::ffi::OsString;
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd};
use std::panic::{UnwindSafe, set_hook, take_hook};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use atomos_aosh_common::read_blocked;
use nix::unistd::getpid;

use crate::common::get_program_name;
use crate::eprintf;
use crate::nix::isatty;
use crate::threads::is_main_thread;

/// What the program does before it exits, normally or by a crash on its
/// main thread: the reader gives the terminal back here.
pub(crate) static AT_EXIT: OnceLock<Box<dyn Fn() + Send + Sync>> = OnceLock::new();

/// Runs [`AT_EXIT`] where it is set and this is the main thread.
fn run_at_exit() {
    if is_main_thread()
        && let Some(at_exit) = AT_EXIT.get()
    {
        at_exit();
    }
}

/// Whether a crash waits for a person: where standard input is a terminal
/// and `FISH_FAST_FAIL` is unset (fish's test drivers set it, so that a
/// crash in a simulated terminal does not hang the run).
fn waits_for_a_person(input_is_terminal: bool, fast_fail: Option<&OsString>) -> bool {
    input_is_terminal && fast_fail.is_none()
}

/// Whether this is the first crash of the process: only the first reports.
fn first_crash() -> bool {
    static PANICKING: AtomicBool = AtomicBool::new(false);
    PANICKING
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
}

/// Reports a crash on standard error and, on the main thread, waits until
/// `input` gives Enter, `q` or its end; another thread's crash ends the
/// process at once (its message is written before, unbuffered).
fn report_crash(on_main_thread: bool, input: BorrowedFd<'_>) {
    eprintf!("%s crashed, please report a bug.", get_program_name());
    if !on_main_thread {
        eprintf!("\n");
        return;
    }
    eprintf!(" Debug PID %d or press Enter to exit\n", getpid().as_raw());
    let mut byte = [0_u8; 1];
    while let Ok(count) = read_blocked(input.as_raw_fd(), &mut byte) {
        if count == 0 || matches!(byte[0], b'q' | b'\n' | b'\r') {
            eprintf!("\n");
            break;
        }
    }
}

/// Runs `main` and exits the process with its status; where a person sits
/// at the terminal, a crash first reports and waits (see the module).
pub(crate) fn panic_handler(main: impl FnOnce() -> i32 + UnwindSafe) -> ! {
    if waits_for_a_person(
        isatty(libc::STDIN_FILENO),
        std::env::var_os("FISH_FAST_FAIL").as_ref(),
    ) {
        let standard_hook = take_hook();
        set_hook(Box::new(move |panic_info| {
            standard_hook(panic_info);
            if !first_crash() {
                return;
            }
            run_at_exit();
            report_crash(is_main_thread(), std::io::stdin().as_fd());
            std::process::abort();
        }));
    }
    let exit_status = main();
    run_at_exit();
    std::process::exit(exit_status)
}

#[cfg(test)]
mod tests {
    mod crash {
        use std::ffi::OsString;
        use std::io::Write as _;
        use std::os::fd::AsFd as _;

        use crate::panic::{first_crash, report_crash, waits_for_a_person};

        /// Verifies: REQ-SHELL-429. Technique: decision-table. Oracle:
        /// fish 4.10.0's `tests/test_driver.py`, which sets `FISH_FAST_FAIL`
        /// so that a crash under the driver does not wait (a crash waits
        /// only at a terminal and not under a test driver).
        #[test]
        fn a_crash_waits_only_at_a_terminal_without_fast_fail() {
            let set = OsString::from("1");
            assert!(waits_for_a_person(true, None));
            assert!(!waits_for_a_person(true, Some(&set)));
            assert!(!waits_for_a_person(false, None));
            assert!(!waits_for_a_person(false, Some(&set)));
        }

        /// Verifies: REQ-SHELL-299. Technique: state-transition. Oracle: an
        /// invariant (one crash of a process reports, the next ones not).
        #[test]
        fn only_the_first_crash_reports() {
            assert!(first_crash());
            assert!(!first_crash());
        }

        /// Verifies: REQ-SHELL-429. Technique: partition. Oracle: fish's
        /// crash handler (the main thread waits for Enter, `q` or the end
        /// of its input; another thread does not read it).
        #[test]
        fn the_main_thread_waits_for_enter_q_or_the_end_and_another_does_not() {
            crate::tests::prelude::test_init();
            for (written, left) in [
                (&b"x\nrest"[..], &b"rest"[..]),
                (b"q", b""),
                (b"\r", b""),
                (b"", b""),
            ] {
                let (reader, writer) = std::io::pipe().expect("a pipe");
                let mut writer = writer;
                writer.write_all(written).expect("written");
                drop(writer);
                report_crash(true, reader.as_fd());
                let mut rest = Vec::new();
                std::io::Read::read_to_end(&mut &reader, &mut rest).expect("read");
                assert_eq!(rest, left);
            }
            let (reader, writer) = std::io::pipe().expect("a pipe");
            (&writer).write_all(b"\n").expect("written");
            report_crash(false, reader.as_fd());
            let mut rest = Vec::new();
            drop(writer);
            std::io::Read::read_to_end(&mut &reader, &mut rest).expect("read");
            assert_eq!(rest, b"\n");
        }
    }
}
