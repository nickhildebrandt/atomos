// SPDX-License-Identifier: Apache-2.0

//! A wake held for the controller: `suspend --tone` keeps the machine
//! awake before its first sleep and after each cycle until `cargo xtask
//! hardware` has checked the tone in the person's session and handed its
//! listening over ([`crate::claims::tone::handed`]), so that no next sleep
//! cuts the check short and no timer guesses how long it takes (roadmap
//! M22.400's laptop part, decision 0263). The harness wrote nothing per
//! cycle before, and its settling after a wake is shorter than a listening
//! over SSH: the hold is the one way the boundary is said and not guessed
//! (accepted by the coordinator, 2026-12-26).
//!
//! The harness says where it is the service manager's own way,
//! `sd_notify(3)`'s status line ([`awake`], read by the controller with
//! `systemctl show --property=StatusText` in the look it makes at the unit
//! anyway), and waits for the controller's word: [`LET_GO`], sent to the
//! unit's main process with `systemctl kill`. The signal is blocked from
//! the start ([`Controller::new`]) and read from a signalfd, so it waits
//! pending where it came early and its default action -- ending the
//! program -- never runs. A wait has its bound ([`HELD_MOST`]): a
//! controller that is gone holds no machine for ever, and a hold its bound
//! ended is that wake's failure, said with its reason.

use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::signal::{self, Masking, SignalSet, SignalfdFlags};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Signal;

use crate::claims::tone::{self, Unhanded};
use crate::machine::Machine;
use crate::record::Record;

/// The controller's word that a held wake may go on.
pub const LET_GO: Signal = Signal::USR1;

/// The longest a wake is held for the controller: the bound `data/bounds`
/// says (`tone-hold`), which the controller sizes a run by. The controller
/// looks at the unit every 2 s, a look the machine does not answer while
/// its link comes back ended after 15 s; its listening is five steps of at
/// most 20 s each, a second's recording among them.
pub const HELD_MOST: Duration = Duration::from_secs(300);

/// What the status line of a held wake begins with; the wake's number
/// follows it -- 0 before the first sleep, then the cycle's -- then ` of `
/// and the cycles asked.
pub const AWAKE: &str = "held for the tone at wake ";

/// The status line of wake `wake` of `wakes`, held.
#[must_use]
pub fn awake(wake: u32, wakes: u32) -> String {
    format!("{AWAKE}{wake} of {wakes}")
}

/// What holds each wake of a claim that sleeps the machine for the tone.
pub trait Hold {
    /// Wake `wake` of `wakes` -- 0 before the first sleep -- held on
    /// `machine` until the controller lets it go, and the listening it
    /// handed over then taken; none where nothing holds the wakes.
    fn listened(
        &mut self,
        machine: &Machine,
        wake: u32,
        wakes: u32,
    ) -> Option<Result<Record, Unheard>>;
}

/// Why a held wake has no listening.
#[derive(Debug, thiserror::Error)]
pub enum Unheard {
    /// The wake was not held, or its hold ended without the word.
    #[error("the wake was not held for it")]
    Unheld(#[source] Released),
    /// Its listening was not handed over.
    #[error(transparent)]
    Unhanded(#[from] Unhanded),
    /// No wake could be held: the hold could not be made, said whole.
    #[error("the wakes could not be held: {0}")]
    Unholdable(String),
}

/// Nothing holds a wake: it goes on to the next sleep after its pause.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Free;

impl Hold for Free {
    fn listened(
        &mut self,
        _machine: &Machine,
        _wake: u32,
        _wakes: u32,
    ) -> Option<Result<Record, Unheard>> {
        None
    }
}

/// The wakes were to be held and cannot be: each is a failure, `why`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unholdable(pub String);

impl Hold for Unholdable {
    fn listened(
        &mut self,
        _machine: &Machine,
        _wake: u32,
        _wakes: u32,
    ) -> Option<Result<Record, Unheard>> {
        Some(Err(Unheard::Unholdable(self.0.clone())))
    }
}

/// Why a wake was not held, or went on without the controller's word.
#[derive(Debug, thiserror::Error)]
pub enum Released {
    /// The service manager gave no notification socket: nothing tells the
    /// controller that the wake is held.
    #[error("the service manager named no notification socket (NotifyAccess=main) to say it on")]
    Unnamed,
    /// The signal could not be blocked or read from a descriptor.
    #[error("the controller's signal could not be awaited")]
    Unawaited(#[source] Errno),
    /// The status could not be said.
    #[error("the status was not said to the service manager")]
    Unsaid(#[source] std::io::Error),
    /// No word came within the bound.
    #[error("no word of the controller came within {} s", .0.as_secs())]
    Unanswered(Duration),
}

/// The controller as the harness waits for it: the service manager's
/// notification socket to say each held wake on, and [`LET_GO`] read from
/// a signalfd.
#[derive(Debug)]
pub struct Controller {
    /// `NOTIFY_SOCKET`'s value.
    socket: String,
    /// [`LET_GO`] read from here.
    signals: OwnedFd,
    /// The longest a wake is held.
    within: Duration,
}

impl Controller {
    /// The controller waited for, each wake held up to `within`, its
    /// status said on `socket` -- `NOTIFY_SOCKET`'s value, where the
    /// service manager gave one. [`LET_GO`] is blocked in the calling
    /// thread, and in every thread it starts after: so the program asks for
    /// it before it starts any.
    ///
    /// # Errors
    ///
    /// [`Released::Unnamed`] without a socket, and
    /// [`Released::Unawaited`] where the signal could not be blocked or its
    /// descriptor made.
    pub fn new(socket: Option<String>, within: Duration) -> Result<Self, Released> {
        let socket = socket
            .filter(|socket| !socket.is_empty())
            .ok_or(Released::Unnamed)?;
        let set = SignalSet::empty()
            .with(LET_GO)
            .map_err(Released::Unawaited)?;
        signal::pthread_sigmask(Masking::Block, set).map_err(Released::Unawaited)?;
        let signals = signal::signalfd(set, SignalfdFlags::NONBLOCK | SignalfdFlags::CLOEXEC)
            .map_err(Released::Unawaited)?;
        Ok(Self {
            socket,
            signals,
            within,
        })
    }

    /// Wake `wake` of `wakes` held until the controller's word, said on the
    /// status line before and after.
    ///
    /// # Errors
    ///
    /// [`Released`] where the status could not be said, or no word came
    /// within the bound.
    pub fn held(&mut self, wake: u32, wakes: u32) -> Result<(), Released> {
        // A word that came after an earlier wake's hold ran out is that
        // wake's: read and dropped, so that it lets no later wake go on.
        while signal::signalfd_read(&self.signals).is_ok() {}
        let deadline = Instant::now() + self.within;
        atomos_journal::notify::notify(
            Some(&self.socket),
            &format!("STATUS={}", awake(wake, wakes)),
        )
        .map_err(Released::Unsaid)?;
        let word = self.word(deadline);
        // Whatever came of it, the status no longer says the wake is held:
        // a controller that looks late does not take it for the next.
        let going = atomos_journal::notify::notify(
            Some(&self.socket),
            &format!("STATUS=going on after wake {wake} of {wakes}"),
        );
        word?;
        going.map_err(Released::Unsaid)
    }

    /// The controller's word, waited for until `deadline`.
    fn word(&self, deadline: Instant) -> Result<(), Released> {
        loop {
            if awaited(signal::signalfd_read(&self.signals), Errno::AGAIN)?.is_some() {
                return Ok(());
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(Released::Unanswered(self.within));
            }
            let mut ready = [PollFd::new(&self.signals, PollFlags::IN)];
            let waited = atomos_syscall::event::poll(&mut ready, Some(&Timespec::from(left)));
            awaited(waited, Errno::INTR)?;
        }
    }
}

/// What a read or a wait of the signal's descriptor that ended with
/// `outcome` leaves: what it gave, nothing where it ended with `tolerated`
/// -- nothing to read yet, a wait cut short by a signal -- and the
/// descriptor's error else.
fn awaited<T>(outcome: Result<T, Errno>, tolerated: Errno) -> Result<Option<T>, Released> {
    match outcome {
        Ok(given) => Ok(Some(given)),
        Err(error) if error == tolerated => Ok(None),
        Err(error) => Err(Released::Unawaited(error)),
    }
}

impl Hold for Controller {
    fn listened(
        &mut self,
        machine: &Machine,
        wake: u32,
        wakes: u32,
    ) -> Option<Result<Record, Unheard>> {
        Some(
            tone::cleared(machine, wake)
                .map_err(Unheard::from)
                .and_then(|()| self.held(wake, wakes).map_err(Unheard::Unheld))
                .and_then(|()| tone::taken(machine, wake).map_err(Unheard::from)),
        )
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixDatagram;
    use std::time::Duration;

    use atomos_syscall_process::Errno;

    use super::{
        AWAKE, Controller, Free, HELD_MOST, Hold, Released, Unheard, Unholdable, awaited, awake,
    };
    use crate::machine::Machine;

    #[test]
    fn a_free_wake_goes_on_and_a_held_one_says_its_wake() {
        let machine = Machine::under("/nonexistent");
        assert!(Free.listened(&machine, 1, 3).is_none());
        assert_eq!(awake(2, 3), "held for the tone at wake 2 of 3");
        assert_eq!(awake(0, 3), "held for the tone at wake 0 of 3");
        assert!(awake(2, 3).starts_with(AWAKE));
    }

    /// Wakes that were to be held and cannot be are each a failure, with
    /// the reason -- never a quiet go-on.
    #[test]
    fn wakes_that_cannot_be_held_are_each_unheard_with_the_reason() {
        let machine = Machine::under("/nonexistent");
        let mut unholdable = Unholdable("no socket".to_owned());
        for wake in [0, 1] {
            let listened = unholdable.listened(&machine, wake, 1);
            assert!(
                matches!(&listened, Some(Err(Unheard::Unholdable(why))) if why == "no socket"),
                "{listened:?}"
            );
        }
        assert_eq!(
            Unheard::Unholdable("no socket".to_owned()).to_string(),
            "the wakes could not be held: no socket"
        );
        assert_eq!(
            Unheard::Unheld(Released::Unanswered(HELD_MOST)).to_string(),
            "the wake was not held for it"
        );
    }

    /// The bound is the one `data/bounds` says, which the controller sizes
    /// a run by.
    #[test]
    fn the_hold_s_bound_is_the_one_the_controller_is_held_to() {
        let bound = include_str!("../data/bounds")
            .lines()
            .find_map(|line| line.strip_prefix("tone-hold\t"))
            .and_then(|value| value.parse::<u64>().ok());
        assert_eq!(bound, Some(HELD_MOST.as_secs()));
    }

    /// A descriptor's error is said; nothing to read yet, or a wait a
    /// signal cut short, is waited past.
    #[test]
    fn the_descriptor_s_error_ends_the_wait_and_its_tolerated_one_does_not() {
        assert_eq!(
            awaited(Ok::<u32, Errno>(7), Errno::AGAIN).ok(),
            Some(Some(7))
        );
        assert_eq!(
            awaited(Err::<u32, Errno>(Errno::AGAIN), Errno::AGAIN).ok(),
            Some(None)
        );
        assert!(matches!(
            awaited(Err::<u32, Errno>(Errno::BADF), Errno::INTR),
            Err(Released::Unawaited(Errno::BADF))
        ));
        assert_eq!(
            Released::Unawaited(Errno::BADF).to_string(),
            "the controller's signal could not be awaited"
        );
    }

    #[test]
    fn without_the_service_manager_s_socket_no_wake_is_held() {
        assert!(matches!(
            Controller::new(None, HELD_MOST),
            Err(Released::Unnamed)
        ));
        assert!(matches!(
            Controller::new(Some(String::new()), HELD_MOST),
            Err(Released::Unnamed)
        ));
        assert_eq!(
            Released::Unnamed.to_string(),
            "the service manager named no notification socket (NotifyAccess=main) to say it on"
        );
    }

    /// No word within the bound: the wake goes on, said so, and the status
    /// said both times. The signal itself is the program's test
    /// (`tests/program.rs`), where the harness is the only thread a signal
    /// to its process reaches.
    #[test]
    fn a_wake_no_word_lets_go_goes_on_after_its_bound_and_says_so() {
        let directory = atomos_testkit::shallow::directory("held").expect("a directory");
        let path = directory.path().join("notify");
        let manager = UnixDatagram::bind(&path).expect("bound");
        // A bound already passed: the wait ends at once, the clock unread.
        let mut controller =
            Controller::new(Some(path.to_string_lossy().into_owned()), Duration::ZERO)
                .expect("waited for");
        let held = controller.held(1, 2);
        assert!(
            matches!(held, Err(Released::Unanswered(within)) if within.is_zero()),
            "{held:?}"
        );
        let mut said = vec![0; 256];
        let length = manager.recv(&mut said).expect("said");
        assert_eq!(&said[..length], b"STATUS=held for the tone at wake 1 of 2");
        let length = manager.recv(&mut said).expect("said");
        assert_eq!(&said[..length], b"STATUS=going on after wake 1 of 2");
        assert_eq!(
            Released::Unanswered(HELD_MOST).to_string(),
            "no word of the controller came within 300 s"
        );
        // Held for the tone: a listening an earlier run left is taken away
        // first, and a hold its bound ended is the wake's failure.
        let machine = Machine::under(directory.path());
        let handed = machine.path(&crate::claims::tone::handed(1));
        std::fs::create_dir_all(handed.parent().expect("a directory")).expect("laid out");
        std::fs::write(&handed, "an earlier run's").expect("written");
        let listened = controller.listened(&machine, 1, 2);
        assert!(
            matches!(
                listened,
                Some(Err(Unheard::Unheld(Released::Unanswered(_))))
            ),
            "{listened:?}"
        );
        assert!(!handed.exists());
        // A socket that is gone: the status is not said, and nothing is
        // waited for.
        drop(manager);
        std::fs::remove_file(&path).expect("removed");
        assert!(matches!(controller.held(2, 2), Err(Released::Unsaid(_))));
    }
}
