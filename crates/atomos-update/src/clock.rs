// SPDX-License-Identifier: Apache-2.0

//! Whether the clock is set, as the updater's judgements read it: the time
//! service's word, asked over its interface by its one client
//! ([`atomos_time_interface::client`], decision 0207) -- the owner's
//! D-20261224-1329-4, the clock's state through an interface of the time
//! service, never a file -- and never the kernel's discipline of the clock
//! read beside it. The service says the clock is synchronised only from
//! sources that proved who they are and met the quorum, and only where the
//! kernel says so too (`STA_UNSYNC` clear, a second of error at most):
//! the one rule every waiter of the machine's waits by.
//!
//! Each judgement asks as long as decisions 0078 and 0098 let it wait
//! ([`asked`]): the minimum's read two minutes at most, and only where the
//! version that runs is of a day before the minimum
//! ([`atomos_image::floor::CLOCK_PATIENCE`]); the raise five
//! ([`atomos_image::floor::RAISE_CLOCK_PATIENCE`]); each push's writer, and
//! a person asking the velocity brake, once -- the service's first answer;
//! and the minimum's read and the raise once too on a machine the build
//! found nothing can set the clock of, whose units say so (`unsettable`). The
//! wait is the client's: the service watched (`Watch`), told at once and
//! again at each change, with no loop and no timer of the updater's own,
//! ended at once where the service says nothing this machine reaches can
//! set the clock. Today is the day the wall clock gives once the service
//! said it is set, so that a wait that ended with the clock set judges by
//! the day it was set to. A service that does not answer at all is no
//! answer: whether the clock is set is then not known ([`Error`]), which
//! each judgement says as such.

use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_journal::Priority;
use atomos_time_interface::client::{self, ANSWERED_WITHIN, Waited};
use atomos_vault::administrator::Day;

use crate::floor::Clock;
use crate::program::say;

/// Why the time service did not say how the clock stands.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// It was not reached, ended the connection before its first answer,
    /// or answered what is no synchronisation.
    #[error("the time service at {} would not say how the clock stands", at.display())]
    Unreached {
        /// Its interface's socket.
        at: PathBuf,
        /// Why.
        #[source]
        source: client::Error,
    },
    /// It took the question and gave no answer in the time the question
    /// left it.
    #[error(
        "the time service at {} did not answer within {} s whether the clock is set",
        at.display(),
        within.as_secs()
    )]
    Unanswered {
        /// Its interface's socket.
        at: PathBuf,
        /// How long its first answer was waited for.
        within: Duration,
    },
}

/// Where the time service's interface is, under the machine's root `root`:
/// its socket ([`atomos_time_interface::SOCKET`]).
#[must_use]
pub fn interface(root: &Path) -> PathBuf {
    root.join(atomos_time_interface::SOCKET.trim_start_matches('/'))
}

/// The time service at [`interface`] under `root` asked how the clock
/// stands, and followed for `within` at most until it says the clock is
/// synchronised: [`Clock::Synchronised`] with today by the clock it set,
/// once it says so; [`Clock::Unsynchronised`] where it said nothing this
/// machine reaches can set the clock, or the time ran out after it
/// answered -- each said, as the reason a judgement made without the clock
/// is made so.
///
/// # Errors
///
/// [`Error`], why the service would not say how the clock stands: not
/// reached, a connection ended before its first answer, an answer that is
/// no synchronisation, or no answer at all -- for the caller to say with
/// what it does without it.
pub fn asked(root: &Path, within: Duration) -> Result<Clock, Error> {
    let at = interface(root);
    let waited = client::wait(&at, within, ANSWERED_WITHIN).map_err(|source| Error::Unreached {
        at: at.clone(),
        source,
    })?;
    judged(&waited, within, || Day::of(std::time::SystemTime::now())).ok_or(Error::Unanswered {
        at,
        within: within.max(ANSWERED_WITHIN),
    })
}

/// The clock as `waited` -- what a wait of `within` came to -- says it,
/// today read by `today` once the service said the clock is synchronised;
/// where it did not, why ([`not_set`]), said at a notice's priority; none
/// where the service never answered.
fn judged(waited: &Waited, within: Duration, today: impl FnOnce() -> Day) -> Option<Clock> {
    if let Waited::Synchronised(_) = waited {
        return Some(Clock::Synchronised(today()));
    }
    let why = not_set(waited, within)?;
    say(
        Priority::Notice,
        format_args!("{why}, and it is taken as not set"),
    );
    Some(Clock::Unsynchronised)
}

/// Why `waited` -- what a wait of `within` came to -- leaves the clock not
/// set: nothing this machine reaches can set it, or the service said it is
/// not synchronised -- at once, where the wait was given no time, or not
/// within the wait. None where it is synchronised, and where the service
/// never answered, which is no word on the clock at all.
fn not_set(waited: &Waited, within: Duration) -> Option<String> {
    match waited {
        Waited::Synchronised(_) | Waited::NotYet(None) => None,
        Waited::Unsettable { reason } => Some(format!(
            "the time service says nothing this machine reaches can set the clock: {reason}"
        )),
        Waited::NotYet(Some(said)) if within.is_zero() => Some(format!(
            "the time service says the clock is not synchronised (it is {})",
            said.standing.word()
        )),
        Waited::NotYet(Some(said)) => Some(format!(
            "the time service did not say the clock is synchronised within {} s (it said {})",
            within.as_secs(),
            said.standing.word()
        )),
    }
}

#[cfg(test)]
mod tests {
    //! The service's answers judged as the updater takes them (technique:
    //! state transitions of the clock's standing, each state the service can
    //! end a wait in; oracle: decision 0207's states -- synchronised alone
    //! is a clock set, today read only then).

    use std::time::Duration;

    use atomos_time_interface::client::Waited;
    use atomos_time_interface::{Standing, Synchronisation};
    use atomos_vault::administrator::Day;

    use super::{judged, not_set};
    use crate::floor::Clock;

    /// Requirement: D-20261224-1329-4 and decisions 0078 and 0098 -- the
    /// clock counts as set where the time service says it is synchronised,
    /// and as not set in every other state it ends a wait in: nothing can
    /// set it, or not yet -- unset, or in holdover, which a clock moved by
    /// anybody else since it was set is too -- and today is read only once
    /// it is set.
    #[test]
    fn synchronised_alone_is_a_clock_set_and_today_is_read_only_then() {
        let today: Day = "2026-12-25".parse().expect("a day");
        // The minimum's patience (decision 0078), as `floor held` gives it.
        let within = Duration::from_secs(u64::from(atomos_image::floor::CLOCK_PATIENCE));
        let synchronised = Synchronisation {
            standing: Standing::Synchronised,
            ..Synchronisation::default()
        };
        assert_eq!(
            judged(&Waited::Synchronised(synchronised), within, || today),
            Some(Clock::Synchronised(today))
        );
        let holdover = Synchronisation {
            standing: Standing::Holdover,
            ..Synchronisation::default()
        };
        for waited in [
            Waited::Unsettable {
                reason: "no server to ask, and no hypervisor's clock".to_owned(),
            },
            Waited::NotYet(Some(Synchronisation::default())),
            Waited::NotYet(Some(holdover)),
        ] {
            for within in [within, Duration::ZERO] {
                assert_eq!(
                    judged(&waited, within, || panic!("today read for {waited:?}")),
                    Some(Clock::Unsynchronised),
                    "{waited:?}"
                );
            }
        }
        // Never answered: no word on the clock at all, which is no clock
        // not set but a question unanswered.
        assert_eq!(
            judged(&Waited::NotYet(None), within, || panic!("today read")),
            None
        );
    }

    /// Requirement: decision 0078 as amended 2026-12-26 -- how a wait for
    /// the clock ended is said, each end in its own words: the boundary of
    /// a wait given no time, which says how the clock stands now, against
    /// one given the minimum's patience, which says it ran out; nothing can
    /// set the clock; and no word where it is set or the service never
    /// answered, which the caller says as not known. Technique: every end
    /// of a wait, the span at its boundary. Oracle: the trialoffline block's
    /// test of the same ends (d3aca3df14f), its words now the time
    /// service's standings.
    #[test]
    fn each_end_of_a_wait_that_leaves_the_clock_not_set_says_why_in_its_own_words() {
        let patience = Duration::from_secs(u64::from(atomos_image::floor::CLOCK_PATIENCE));
        let unset = Waited::NotYet(Some(Synchronisation::default()));
        assert_eq!(
            not_set(&unset, Duration::ZERO).as_deref(),
            Some("the time service says the clock is not synchronised (it is unset)")
        );
        assert_eq!(
            not_set(&unset, patience),
            Some(format!(
                "the time service did not say the clock is synchronised within {} s (it said \
                 unset)",
                patience.as_secs()
            ))
        );
        for within in [Duration::ZERO, patience] {
            assert_eq!(
                not_set(
                    &Waited::Unsettable {
                        reason: "no time source".to_owned(),
                    },
                    within
                )
                .as_deref(),
                Some(
                    "the time service says nothing this machine reaches can set the clock: no \
                      time source"
                )
            );
            assert_eq!(not_set(&Waited::NotYet(None), within), None);
            assert_eq!(
                not_set(
                    &Waited::Synchronised(Synchronisation {
                        standing: Standing::Synchronised,
                        ..Synchronisation::default()
                    }),
                    within
                ),
                None
            );
        }
    }
}
