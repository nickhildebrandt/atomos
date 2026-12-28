// SPDX-License-Identifier: Apache-2.0

//! The kernel's clock marked unsynchronised where it stands, as
//! `mark-unsynchronised`: what `updates:clock_wait_unprivileged` asks of the
//! machine so that the updater's raise waits for the clock while the claim
//! looks at it (decision 0078).
//!
//! One call of `clock_adjtime(2)` writes the status word alone
//! (`ADJ_STATUS`), as the time service's steerer marks it unsynchronised,
//! by the one write of atomos-syscall's, `Timex::marking`: `STA_UNSYNC` in
//! place of the word's marks, so that no leap second stays announced, and
//! every other bit as the kernel last said it -- the kernel's own
//! discipline -- but `STA_NANO`, which the kernel sets because every
//! write of atomos-syscall's is made in nanoseconds (`ADJ_NANO`), as the
//! time service's own writes are. The clock is neither stepped nor slewed,
//! its frequency correction and its errors are kept, and nothing that
//! waits for the clock to be set is woken: a waiter that asks the kernel (`atomos-time wait`,
//! the one rule: `STA_UNSYNC` clear, a second of error at most) finds it
//! unsynchronised, until the time service, started again, marks it
//! synchronised.
//!
//! The claim marked it by a step until 2026-12-26: `date -s` to the time a
//! `date` read before the process that set it started, which the kernel
//! marks unsynchronised too (`ntp_clear`) -- but which left the clock behind
//! by that start, 3.2 to 17.7 ms measured under a gate's load, and the time
//! service, started again, slewed it away for minutes, through the windows
//! other claims and tests measured the clock in (clockslewmeasure,
//! 2026-12-26). A step also drops what the kernel's loop still had to slew
//! and wakes every timer cancelled on a set. A mark is none of that.

use std::process::ExitCode;

use atomos_syscall::time::{Timex, TimexStatus};
use atomos_syscall_process::Errno;

/// The verb, as the daemon is run with it.
pub(crate) const VERB: &str = "mark-unsynchronised";

/// `mark-unsynchronised`: the kernel's clock marked unsynchronised
/// ([`marked`]), by the kernel's own call
/// ([`crate::probe::clock::adjusted`]); it takes no argument. Silent
/// where it was marked; why not, on its standard error, and a failure,
/// where it was not.
pub(crate) fn mark_unsynchronised(arguments: &[String]) -> ExitCode {
    crate::program::exited(VERB, asked(arguments, crate::probe::clock::adjusted))
}

/// [`marked`] by `adjust`, where `arguments` are none: the usage, where
/// there are any.
fn asked(
    arguments: &[String],
    adjust: impl FnMut(&Timex) -> Result<Timex, Errno>,
) -> Result<(), String> {
    if arguments.is_empty() {
        marked(adjust)
    } else {
        Err(format!("usage: {VERB}"))
    }
}

/// The wall clock's status word read by `adjust`, and written again
/// marked unsynchronised, as the time service's steerer marks it
/// ([`Timex::marking`]).
///
/// # Errors
///
/// What the kernel answered, where it would not say the status or would
/// not take the mark: `EPERM` without `CAP_SYS_TIME` in the initial
/// namespace.
fn marked(mut adjust: impl FnMut(&Timex) -> Result<Timex, Errno>) -> Result<(), String> {
    let read = adjust(&Timex::READ).map_err(|error| {
        format!(
            "the clock's status could not be read: {}",
            atomos_error::said(&error)
        )
    })?;
    adjust(&Timex::marking(read.status, TimexStatus::UNSYNC)).map_err(|error| {
        format!(
            "the clock could not be marked unsynchronised: {}",
            atomos_error::said(&error)
        )
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    //! The mark asked of a model of the kernel's call (technique: state
    //! transition of the status word, and the call refused at each of its
    //! two steps; oracle: `clock_adjtime(2)` -- `ADJ_STATUS` writes the word
    //! alone, and a write in nanoseconds sets `STA_NANO`). No test marks the
    //! clock of the machine it runs on: the kernel's call itself is the
    //! prober's, `crate::probe::clock::adjusted`, read there.

    use atomos_syscall::time::{Timex, TimexModes, TimexStatus};
    use atomos_syscall_process::Errno;

    use super::{asked, marked};

    /// A model of the kernel's call over a status word `word`: each call
    /// recorded, a write of the status taken -- `STA_NANO` set, as a write
    /// in nanoseconds sets it -- the word answered; refused with `refusal`
    /// at the call numbered `refused`, counting from 0.
    fn model(
        word: TimexStatus,
        refused: Option<(usize, Errno)>,
    ) -> (Result<(), String>, Vec<Timex>, TimexStatus) {
        let mut calls = Vec::new();
        let mut now = word;
        let came = marked(|asked| {
            let call = calls.len();
            calls.push(*asked);
            if let Some((at, refusal)) = refused
                && at == call
            {
                return Err(refusal);
            }
            if asked.modes.contains(TimexModes::STATUS) {
                now = asked.status | TimexStatus::NANO;
            }
            Ok(Timex {
                status: now,
                ..Timex::READ
            })
        });
        (came, calls, now)
    }

    /// Requirement: the claim leaves the clock as it found it (clockclaimstep,
    /// 2026-12-26), marked unsynchronised as the time service's steerer
    /// marks it (fix round 1) -- the status word alone written, `STA_UNSYNC`
    /// in place of the word's marks, so that a leap second announced does
    /// not stay announced beside it, and every other bit as the kernel said
    /// it: the kernel's loop, the bits it alone writes. Nothing else -- no
    /// time, no offset, no frequency, no errors -- is in the call; the
    /// kernel sets `STA_NANO` for it, as for every write of
    /// atomos-syscall's.
    #[test]
    fn the_status_word_alone_is_written_unsynchronised_as_the_steerer_writes_it() {
        let (pll, nano, unsync) = (TimexStatus::PLL, TimexStatus::NANO, TimexStatus::UNSYNC);
        for (word, written) in [
            (TimexStatus::empty(), unsync),
            (nano, nano | unsync),
            (pll | TimexStatus::INS | nano, pll | nano | unsync),
            (
                TimexStatus::DEL | TimexStatus::FLL,
                TimexStatus::FLL | unsync,
            ),
            (unsync, unsync),
        ] {
            let (came, calls, now) = model(word, None);
            assert_eq!(came, Ok(()), "{word:?}");
            assert_eq!(
                calls,
                [
                    Timex::READ,
                    Timex {
                        modes: TimexModes::STATUS,
                        status: written,
                        ..Timex::READ
                    }
                ],
                "{word:?}"
            );
            // The steerer's own write of the mark, atomos-syscall's one.
            assert_eq!(calls[1], Timex::marking(word, unsync), "{word:?}");
            assert_eq!(now, written | nano);
        }
    }

    /// Requirement: a mark not taken is a failure that says which step the
    /// kernel refused, and a status it would not say is never written.
    #[test]
    fn a_refused_read_writes_nothing_and_a_refused_mark_is_said() {
        let (came, calls, now) = model(TimexStatus::PLL, Some((0, Errno::INVAL)));
        assert_eq!(
            came,
            Err(format!(
                "the clock's status could not be read: {}",
                atomos_error::said(&Errno::INVAL)
            ))
        );
        assert_eq!(calls, [Timex::READ]);
        assert_eq!(now, TimexStatus::PLL);
        let (came, calls, now) = model(TimexStatus::PLL, Some((1, Errno::PERM)));
        assert_eq!(
            came,
            Err(format!(
                "the clock could not be marked unsynchronised: {}",
                atomos_error::said(&Errno::PERM)
            ))
        );
        assert_eq!(calls.len(), 2);
        assert_eq!(now, TimexStatus::PLL);
    }

    /// Requirement: the verb takes no argument; one given is refused
    /// before the kernel is asked anything.
    #[test]
    fn an_argument_is_refused_before_the_kernel_is_asked() {
        let came = asked(&["now".to_owned()], |_| panic!("the kernel asked"));
        assert_eq!(came, Err("usage: mark-unsynchronised".to_owned()));
        let mut calls = 0;
        let came = asked(&[], |_| {
            calls += 1;
            Ok(Timex::READ)
        });
        assert_eq!((came, calls), (Ok(()), 2));
    }
}
