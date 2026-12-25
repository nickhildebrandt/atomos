// SPDX-License-Identifier: Apache-2.0

//! The program run by the kernel on a frame (`BPF_PROG_TEST_RUN`): the
//! context a frame is run in, and a run made again where the kernel cut it
//! short, told apart from a run the kernel refused.
//!
//! **Why a run is cut short.** One call runs the program `repeat` times,
//! and between two of them the kernel ends the call with `EINTR` where
//! `signal_pending()` holds for the calling thread (`bpf_test_timer_continue`
//! in `net/bpf/test_run.c`): a call it never restarts, since it returns
//! `EINTR` and not `ERESTARTSYS`, and one that copies nothing out. A run of
//! one is never cut short -- the kernel counts it done before it looks --
//! so only a measuring run of many is. `signal_pending()` holds for what
//! interrupts a socket's timed read (CONTRIBUTING.md §5d rule 38) -- a stop
//! and a continue, a cgroup's freezer, a debugger, a signal with a handler
//! -- and besides for the system's freezer at a suspend and for work the
//! kernel queues for the thread (`TIF_NOTIFY_SIGNAL`: `io_uring`'s, a live
//! patch's transition); a signal the process ignores is dropped when it is
//! sent and cuts nothing short. Measured on atomos-build2 (Linux 6.12,
//! 2026-12-20), a run of 100,000 lasting 45 to 135 ms in a process of two
//! threads: of 20 stops and continues sent while a run lasted by the wall
//! clock, 11 cut it short, and of 20 cgroup freezes and thaws 14 -- the
//! others came before the call began or after it ended, as nothing then
//! told where each fell; the kernel looks for a pending signal after every
//! run, and `atomos-testd`'s stopped runs, which read where each stop fell,
//! find every one that fell into a run of many cut it short (below);
//! `SIGCHLD`, `SIGWINCH`,
//! `SIGURG` and `SIGCONT` sent with their default disposition none of 260
//! to 280 runs, nor did 45,738 children ending of a thread beside the run;
//! and the same children ending with a handler for `SIGCHLD` cut one run of
//! 283 short -- a signal sent to their thread while the C library's
//! `posix_spawn` holds every signal blocked there, and so handed to the
//! measuring thread instead.
//!
//! **What a run made again means.** The kernel has run the frame some
//! times on the instance's maps when it ends the call; made again, it runs
//! it `repeat` times more on the same maps. That is a longer run of the
//! same frame, as the call itself is many -- the verdict the last run's,
//! the time the mean of the call made again -- where the frame's verdict
//! does not depend on what its earlier runs wrote to the maps: the caller
//! hands a run of many only such a frame, as the claim's measured frames
//! are.
//!
//! **Proven where it runs.** What this relies on -- `EINTR` and no
//! restart, the run made again coming to the program's verdict, a run of
//! one never cut short -- `atomos-testd`'s `xdp-verdicts` asks of each
//! booted machine's own kernel, in a process of its own that it stops and
//! continues as the runs go on (docs/boot/testd.md): a kernel that came to
//! restart a run, end it otherwise, or cut a run of one short fails it.
//!
//! **The limit.** A run is made at most [`ATTEMPTS`] times in all, as
//! libbpf and aya make a program's load again that the verifier gave up on
//! for a pending signal (`EAGAIN`, `PROG_LOAD_ATTEMPTS` in libbpf): what
//! comes again faster than a run lasts cuts every attempt short however
//! many are made, and is said as runs cut short, never as a refusal. Every
//! other failure of the call is the kernel's refusal, its error said as its
//! cause.

use std::io::ErrorKind;

use aya::programs::ProgramError;

/// How often a run is made in all, at most, while the kernel cuts it
/// short.
pub const ATTEMPTS: u32 = 5;

/// A run the kernel did not make to its end.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A run the kernel cut short at every attempt: no refusal of its.
    #[error(
        "the kernel cut its run of the program short {} times in a row",
        ATTEMPTS
    )]
    Interrupted(#[source] ProgramError),
    /// A run the kernel refused.
    #[error("the kernel refused to run the program")]
    Refused(#[source] ProgramError),
    /// A program not there to run.
    #[error("the program was not there to run")]
    Program(#[source] ProgramError),
}

/// A run the kernel made to its end: what it came to, and how often it was
/// cut short before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Run<T> {
    /// What the run came to.
    pub ran: T,
    /// How often it was cut short and made again.
    pub interruptions: u32,
}

/// The context `frame` is run in, arriving on the interface `ifindex`:
/// `struct xdp_md` -- `data`, `data_end`, `data_meta`, `ingress_ifindex`,
/// `rx_queue_index`, `egress_ifindex`, each four bytes in the machine's
/// order -- the frame whole, no metadata.
#[must_use]
pub fn context(frame: &[u8], ifindex: u32) -> Vec<u8> {
    let end = u32::try_from(frame.len()).unwrap_or(u32::MAX);
    [0, end, 0, ifindex, 0, 0]
        .into_iter()
        .flat_map(u32::to_ne_bytes)
        .collect()
}

/// `run` made until it ends, at most [`ATTEMPTS`] times in all while the
/// kernel cuts it short.
///
/// # Errors
///
/// [`Error::Interrupted`] where the kernel cut every attempt short,
/// [`Error::Refused`] where it refused the run, and [`Error::Program`]
/// where the program was not there to run.
pub fn uninterrupted<T>(mut run: impl FnMut() -> Result<T, ProgramError>) -> Result<Run<T>, Error> {
    let mut interruptions = 0;
    loop {
        match run() {
            Ok(ran) => return Ok(Run { ran, interruptions }),
            Err(ProgramError::SyscallError(error)) => {
                if error.io_error.kind() != ErrorKind::Interrupted {
                    return Err(Error::Refused(ProgramError::SyscallError(error)));
                }
                if interruptions + 1 == ATTEMPTS {
                    return Err(Error::Interrupted(ProgramError::SyscallError(error)));
                }
                interruptions += 1;
            }
            Err(error) => return Err(Error::Program(error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use aya::programs::ProgramError;
    use aya::sys::SyscallError;

    use super::{ATTEMPTS, Error, Run, context, uninterrupted};

    /// The kernel's failure of a run, numbered `code`, as aya hands it on.
    fn failed(code: i32) -> ProgramError {
        ProgramError::SyscallError(SyscallError {
            call: "bpf_prog_test_run",
            io_error: io::Error::from_raw_os_error(code),
        })
    }

    /// A kernel that cuts the first `interruptions` runs short (`EINTR`)
    /// and then gives the verdict 2, and how often it was asked.
    fn interrupting(interruptions: u32) -> (Result<Run<u32>, Error>, u32) {
        let mut asked = 0;
        let ran = uninterrupted(|| {
            asked += 1;
            if asked <= interruptions {
                Err(failed(4))
            } else {
                Ok(2)
            }
        });
        (ran, asked)
    }

    /// Verifies: REQ-FIREWALL-169. Technique: boundary. Oracle: specification.
    #[test]
    fn a_run_cut_short_is_made_again_and_says_how_often() {
        let (ran, asked) = interrupting(ATTEMPTS - 1);
        assert_eq!(
            ran.ok(),
            Some(Run {
                ran: 2,
                interruptions: ATTEMPTS - 1
            })
        );
        assert_eq!(asked, ATTEMPTS);
        let (ran, asked) = interrupting(0);
        assert_eq!(
            ran.ok(),
            Some(Run {
                ran: 2,
                interruptions: 0
            })
        );
        assert_eq!(asked, 1);
    }

    /// Verifies: REQ-FIREWALL-169. Technique: boundary. Oracle: specification.
    #[test]
    fn a_run_cut_short_at_every_attempt_is_said_so_and_not_refused() {
        let (ran, asked) = interrupting(u32::MAX);
        assert_eq!(asked, ATTEMPTS);
        let error = ran.expect_err("cut short every time");
        assert!(
            matches!(error, Error::Interrupted(_)),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(
            atomos_error::said(&error),
            "the kernel cut its run of the program short 5 times in a row: \
             `bpf_prog_test_run` failed: Interrupted system call (os error 4)"
        );
    }

    /// Verifies: REQ-FIREWALL-169. Technique: boundary, partition. Oracle: specification.
    #[test]
    fn every_number_of_runs_cut_short_ends_within_the_attempts_or_is_said_so() {
        for interruptions in 0..ATTEMPTS * 3 {
            let (ran, asked) = interrupting(interruptions);
            if interruptions < ATTEMPTS {
                assert_eq!(asked, interruptions + 1);
                assert_eq!(
                    ran.ok(),
                    Some(Run {
                        ran: 2,
                        interruptions
                    })
                );
            } else {
                assert_eq!(asked, ATTEMPTS);
                assert!(matches!(ran, Err(Error::Interrupted(_))), "{interruptions}");
            }
        }
    }

    /// Verifies: REQ-FIREWALL-169. Technique: partition. Oracle: specification.
    #[test]
    fn a_run_the_kernel_refuses_is_not_made_again_and_says_why() {
        for (code, why) in [
            (22, "Invalid argument (os error 22)"),
            (1, "Operation not permitted (os error 1)"),
            // ENOTSUPP, the kernel's own, which the C library has no text
            // for: said by its number.
            (524, "Unknown error 524 (os error 524)"),
        ] {
            let mut asked = 0;
            let error = uninterrupted(|| -> Result<u32, ProgramError> {
                asked += 1;
                Err(failed(code))
            })
            .expect_err("refused");
            assert_eq!(asked, 1, "{code}");
            assert!(
                matches!(error, Error::Refused(_)),
                "{}",
                atomos_error::said(&error)
            );
            assert_eq!(
                atomos_error::said(&error),
                format!("the kernel refused to run the program: `bpf_prog_test_run` failed: {why}")
            );
        }
    }

    #[test]
    fn a_program_not_loaded_is_no_refusal_of_a_run() {
        let mut asked = 0;
        let error = uninterrupted(|| -> Result<u32, ProgramError> {
            asked += 1;
            Err(ProgramError::NotLoaded)
        })
        .expect_err("not loaded");
        assert_eq!(asked, 1);
        assert_eq!(
            atomos_error::said(&error),
            "the program was not there to run: the program is not loaded"
        );
    }

    #[test]
    fn a_frame_is_run_whole_as_arriving_on_its_interface_with_no_metadata() {
        let words = |bytes: Vec<u8>| -> Vec<u32> {
            let (words, rest) = bytes.as_chunks::<4>();
            assert!(rest.is_empty(), "{} bytes over", rest.len());
            words.iter().copied().map(u32::from_ne_bytes).collect()
        };
        assert_eq!(words(context(&[0; 60], 7)), [0, 60, 0, 7, 0, 0]);
        assert_eq!(words(context(&[], 1)), [0, 0, 0, 1, 0, 0]);
    }
}
