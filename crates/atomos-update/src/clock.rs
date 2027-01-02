// SPDX-License-Identifier: Apache-2.0

//! Whether the clock is set, as the updater's judgements read it: the time
//! service's word, asked over its interface by its one client
//! ([`atomos_time_interface::client`], decision 0207) -- the owner's
//! D-20261224-1329-4, the clock's state through an interface of the time
//! service, never a file. The service says the clock is synchronised only
//! from sources that proved who they are and met the quorum, and only
//! where the kernel says so too (`STA_UNSYNC` clear, a second of error at
//! most): the one rule every waiter of the machine's waits by. Where the
//! answer cannot be undone -- whether a version older than one already
//! taken may run or be written, the minimum's check and each push's
//! writer, or whether the velocity brake's evidence is taken away for its
//! age, its keeper -- the service is not taken at its word alone: the kernel's flag, read once as
//! the answer came, is the guard against a service that lies
//! (`atomos_time_interface::client::for_what_cannot_be_undone`, decision 0078 as
//! amended 2026-12-31), which the program applies to what is asked here.
//!
//! Each judgement asks as long as decisions 0078 and 0098 let it wait
//! ([`asked`]): the check of the minimum two minutes at most, and only
//! where the version that runs is of a day before the minimum
//! ([`atomos_image::floor::CLOCK_PATIENCE`]); the raise five
//! ([`atomos_image::floor::RAISE_CLOCK_PATIENCE`]); each push's writer, the
//! velocity brake's passes and a person asking the brake once -- the
//! service's first answer; and the check and the raise once too on a
//! machine whose configuration gives nothing that can set its clock, whose
//! units say so (`unsettable`). The wait is the client's one wait
//! ([`client::wait`]), which `atomos-time wait` waits by too: the service
//! watched (`Watch`), told at once and again at each change, with no loop
//! and no timer of the updater's own, ended at once where the service says
//! nothing this machine reaches can set the clock, and its first answer
//! waited for [`ANSWERED_WITHIN`] at least -- the service's start, where
//! the call started it, and a round of its own. Today is the day the wall
//! clock gives once the service said it is set, so that a wait that ended
//! with the clock set judges by the day it was set to. A service that
//! cannot be reached, or does not answer at all, is no answer: whether the
//! clock is set is then not known ([`Error`]), which each judgement says as
//! such, never as a clock set.

use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_journal::message::update;
use atomos_journal::{Priority, say};
use atomos_time_interface::client::{self, ANSWERED_WITHIN, Waited};
use atomos_vault::administrator::Day;

use crate::floor::Clock;

atomos_error::error! {
    /// Why the time service did not say how the clock stands: it was not
    /// reached within the time, ended the connection before its first answer,
    /// gave none within [`ANSWERED_WITHIN`], or answered what is no
    /// synchronisation.
    #[error("the time service at {} would not say how the clock stands", at.display())]
    #[derive(Debug)]
    pub struct Error {
        /// Its interface's socket.
        pub at: PathBuf,
        /// Why.
        #[source]
        pub source: client::Error,
    }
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
/// answered. Its socket, where it is away -- not there, or refusing -- is
/// waited for while the time is left, as the clock is.
///
/// # Errors
///
/// [`Error`], why the service would not say how the clock stands -- for
/// the caller to say with what it does without it.
pub fn asked(root: &Path, within: Duration) -> Result<Clock, Error> {
    let at = interface(root);
    match client::wait(&at, within, ANSWERED_WITHIN) {
        Ok(waited) => Ok(judged(&waited, Day::today)),
        Err(source) => Err(Error { at, source }),
    }
}

/// The clock as `waited` -- what a wait came to -- says it: set, today
/// read by `today` once the service said the clock is synchronised and
/// only then; not set in every other state the service ends a wait in.
fn judged(waited: &Waited, today: impl FnOnce() -> Day) -> Clock {
    match waited {
        Waited::Synchronised(_) => Clock::Synchronised(today()),
        Waited::Unsettable { .. } | Waited::NotYet(_) => Clock::Unsynchronised,
    }
}

/// What a wait of `within` for the clock that ended with it not set says:
/// at the time service's first answer where it was given no time, within
/// the time where it was -- ended early where the service said nothing
/// this machine reaches can set it.
pub(crate) fn unset(within: Duration) -> String {
    if within.is_zero() {
        "the clock is not synchronised, as the time service first answered (`atomos-time \
         status` says why)"
            .to_owned()
    } else {
        format!(
            "the clock is not synchronised within {} s, as the time service says (`atomos-time \
             status` says why)",
            within.as_secs()
        )
    }
}

/// How long a judgement of the minimum follows the time service: `seconds`
/// where something can set the clock (`settable`), as decision 0078 lets
/// it wait; its first answer alone where nothing the machine reaches can,
/// as the build found from the configuration -- a wait there is a verdict
/// delayed and never changed, and the service, given every server the
/// project names, those this machine has no way to among them, would say
/// only that the clock is not set yet.
pub(crate) fn patience(settable: bool, seconds: u32) -> Duration {
    if settable {
        Duration::from_secs(u64::from(seconds))
    } else {
        Duration::ZERO
    }
}

/// Whether something can set the machine's clock, as the word `clock` a
/// unit hands the program says, the module having written it from the
/// configuration ([`atomos_image::floor::SETTABLE`],
/// [`atomos_image::floor::UNSETTABLE`]); none for a word it does not know,
/// said with what it was `asked`: a unit that would wait, or warn, as the
/// machine does not.
pub(crate) fn settable_of(clock: &str, asked: &str) -> Option<bool> {
    match clock {
        atomos_image::floor::SETTABLE => Some(true),
        atomos_image::floor::UNSETTABLE => Some(false),
        _ => {
            say(
                Priority::Error,
                &update::CLOCK_WORD_UNKNOWN,
                format_args!(
                    "asked {asked} on a clock {clock:?}: it is `{}` or `{}`, as the module writes \
                     the unit",
                    atomos_image::floor::SETTABLE,
                    atomos_image::floor::UNSETTABLE
                ),
            );
            None
        }
    }
}

#[cfg(test)]
mod tests {
    //! The service's answers judged as the updater takes them (technique:
    //! state transitions of the clock's standing, each state the service can
    //! end a wait in; oracle: decision 0207's states -- synchronised alone
    //! is a clock set, today read only then).

    use atomos_time_interface::client::Waited;
    use atomos_time_interface::{Standing, Synchronisation};
    use atomos_vault::administrator::Day;

    use super::judged;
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
        let synchronised = Synchronisation {
            standing: Standing::Synchronised,
            ..Synchronisation::default()
        };
        assert_eq!(
            judged(&Waited::Synchronised(synchronised), || today),
            Clock::Synchronised(today)
        );
        let holdover = Synchronisation {
            standing: Standing::Holdover,
            ..Synchronisation::default()
        };
        for waited in [
            Waited::Unsettable {
                reason: "no server to ask, and no hypervisor's clock".to_owned(),
            },
            Waited::NotYet(Synchronisation::default()),
            Waited::NotYet(holdover),
        ] {
            assert_eq!(
                judged(&waited, || panic!("today read for {waited:?}")),
                Clock::Unsynchronised,
                "{waited:?}"
            );
        }
    }
}
