// SPDX-License-Identifier: Apache-2.0

//! Whether the clock is synchronised, as the kernel says it, and the one
//! wait for it: what `atomos-time wait` waits for before `time-sync.target`
//! is reached, in place of `chronyc waitsync`, and what the updater's check
//! of the minimum version waits for where its verdict needs the clock
//! (decision 0078, as amended 2026-12-26).
//!
//! The kernel's word is the standard signal -- `STA_UNSYNC` clear, and a
//! maximum error under a bound -- which `timedatectl` and
//! `systemd-time-wait-sync` read too. In atomos only the time service's
//! steerer sets it, and only for a clock set from sources that met the
//! quorum, or from the hypervisor's clock. The bound and the rule are
//! written once below both the time service and the updater, which asks it
//! too (§5d rule 28): [`atomos_syscall::time::synchronised`].
//!
//! A waiter looks at that word again only when something happened that
//! may have changed it, as `systemd-time-wait-sync` does
//! (`src/timesync/wait-sync.c`): the clock set -- a timer on the wall
//! clock that the kernel cancels as it is set (`TFD_TIMER_CANCEL_ON_SET`)
//! -- or the time service's word, a marker it keeps beside its status
//! record ([`crate::FILE`]), [`MARKER`], while it holds the clock
//! synchronised, which covers what sets no clock: a slew's end, the mark
//! set without a step. It watches before it looks the first time, so that
//! nothing that happens between is missed, and it watches the directory's
//! parent too, so that a directory made, or made again by a service
//! started again, is watched as it comes. Unlike systemd's, the marker
//! alone releases nobody: it wakes the waiter, which then asks the kernel
//! -- the one word every reader of the clock's state takes. A second
//! marker, [`UNSETTABLE`], says that nothing the machine reaches can set
//! its clock: the waiter then ends as its time ran out, at once.
//!
//! The markers lie in the record's place and are the time service's word
//! as the record is, so their one definition is here, beside it; the wait
//! with them, as two programs wait -- the time service's `wait` and the
//! updater -- and a program's library is no other program's dependency
//! (CONTRIBUTING.md §5d rule 4). What a wait ended in is returned, and each
//! program says it as it says its own lines.

#![expect(
    clippy::disallowed_types,
    reason = "a watch of its own of the record's directory, its mask named until 05-servingusers5 takes it onto atomos-event-loop's FileWatch (ci/owners.tsv, roadmap M22.622)"
)]

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::fs::inotify::{self, CreateFlags, WatchFlags};
use atomos_syscall::malformed::Unreadable;
use atomos_syscall::time::{
    Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec, Timex, TimexStatus,
    clock_adjtime, timerfd_create, timerfd_settime,
};
use atomos_syscall_process::Errno;

/// The marker the synchronising process keeps beside its status record
/// while it holds the clock synchronised -- made as the quorum and the
/// kernel say so, taken away as either stops saying it, and as the process
/// stops.
pub const MARKER: &str = "synchronised";

/// The marker the synchronising process keeps beside its status record
/// while nothing this machine reaches can set its clock -- no server to
/// ask, and no hypervisor's clock the kernel holds --
/// so that a waiter ends at once, as after its time, rather than holding
/// `time-sync.target` and every calendar timer behind it for its whole
/// wait. A clock read later takes it away.
pub const UNSETTABLE: &str = "unsettable";

/// What wakes a waiter, so that it looks at the kernel's word again.
pub trait Woken {
    /// Whether anything can still set the clock, as the synchronising
    /// process last said: false once it marked that nothing can
    /// ([`UNSETTABLE`]).
    fn settable(&self) -> bool;

    /// Whether something happened within `within` that may have changed
    /// the clock's state: false where the time ran out first.
    ///
    /// # Errors
    ///
    /// [`Error::Unwaited`] where the events could not be waited for, and
    /// [`Error::Unheard`] where what they told could not be read.
    fn woken(&mut self, within: Duration) -> Result<bool, Error>;
}

/// The machine's events a waiter is woken by: the clock set, and every
/// change in the time service's runtime directory or of the directory in
/// its parent.
#[derive(Debug)]
pub struct Watched {
    /// The watches on the directory and its parent.
    changes: OwnedFd,
    /// The timer the kernel cancels as the clock is set.
    timer: OwnedFd,
    /// When the timer would run out: never, on the machine.
    expires: Timespec,
    /// The time service's runtime directory.
    directory: PathBuf,
}

impl Watched {
    /// The events of `directory`, the time service's runtime directory,
    /// and of the clock, watched from now on.
    ///
    /// # Errors
    ///
    /// What the kernel answered, where a watch or the timer could not be
    /// made.
    pub fn of(directory: &Path) -> Result<Self, Errno> {
        Self::expiring(
            directory,
            Timespec {
                tv_sec: i64::MAX,
                tv_nsec: 0,
            },
        )
    }

    /// [`Self::of`], its timer running out at `expires` on the wall clock:
    /// systemd's far future on the machine, so that it wakes nobody but by
    /// the clock set.
    fn expiring(directory: &Path, expires: Timespec) -> Result<Self, Errno> {
        #[expect(
            clippy::disallowed_methods,
            reason = "a watch of its own of the record's directory, granted until 05-servingusers5 takes it onto atomos-event-loop's FileWatch (ci/owners.tsv, roadmap M22.622)"
        )]
        let changes = inotify::init(CreateFlags::NONBLOCK)?;
        let parent = directory.parent().unwrap_or(directory);
        inotify::add_watch(&changes, parent, WatchFlags::CREATE | WatchFlags::MOVED_TO)?;
        let timer = timerfd_create(TimerfdClockId::Realtime, TimerfdFlags::NONBLOCK)?;
        let watched = Self {
            changes,
            timer,
            expires,
            directory: directory.to_owned(),
        };
        watched.armed()?;
        watched.watched()?;
        Ok(watched)
    }

    /// The timer set to run out at [`Self::expires`], cancelled as the
    /// clock is set.
    fn armed(&self) -> Result<(), Errno> {
        timerfd_settime(
            &self.timer,
            TimerfdTimerFlags::ABSTIME | TimerfdTimerFlags::CANCEL_ON_SET,
            &Itimerspec {
                it_interval: Timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                },
                it_value: self.expires,
            },
        )
    }

    /// The timer read -- cancelled as the clock was set (`ECANCELED`), run
    /// out, or with nothing to read (`EAGAIN`) -- and armed again for the
    /// next.
    fn rearmed(&self) -> Result<(), Errno> {
        let read = atomos_syscall::io::read(&self.timer, &mut [0; 8]);
        if !matches!(read, Err(Errno::CANCELED | Errno::AGAIN)) {
            read?;
        }
        self.armed()
    }

    /// The directory watched for its marker made, where it is there: a
    /// watch added again where one stands is the same.
    fn watched(&self) -> Result<(), Errno> {
        let added = inotify::add_watch(
            &self.changes,
            &self.directory,
            WatchFlags::CREATE | WatchFlags::MOVED_TO | WatchFlags::CLOSE_WRITE,
        );
        if matches!(added, Err(Errno::NOENT)) {
            return Ok(());
        }
        added.map(drop)
    }
}

impl Woken for Watched {
    fn settable(&self) -> bool {
        !self.directory.join(UNSETTABLE).exists()
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "a wait of its own over poll(2), standing when the row came, granted until 05-servingtime takes it onto the event loop's wall timer, by 2027-03-26 (ci/owners.tsv, decision 0149)"
    )]
    fn woken(&mut self, within: Duration) -> Result<bool, Error> {
        let mut asked = [
            PollFd::new(&self.changes, PollFlags::IN),
            PollFd::new(&self.timer, PollFlags::IN),
        ];
        if poll(&mut asked, Some(&Timespec::from(within))).map_err(Error::Unwaited)? == 0 {
            return Ok(false);
        }
        let (changed, set) = (asked[0].revents(), asked[1].revents());
        if !changed.is_empty() {
            // What changed is asked of the kernel, not of the events.
            inotify::drained(&self.changes, drop).map_err(Error::Unheard)?;
            // The directory made again, or made at all, is watched now.
            self.watched().map_err(Error::Unwaited)?;
        }
        if !set.is_empty() {
            self.rearmed().map_err(Error::Unwaited)?;
        }
        Ok(true)
    }
}

/// The kernel's word on the clock, asked as every reader of the clock's
/// state asks it -- `clock_adjtime(2)` on the wall clock, read and never
/// changed: whether it is marked unsynchronised, and its maximum error in
/// microseconds.
///
/// # Errors
///
/// The kernel's error, where it would not say.
pub fn synchronisation() -> Result<(bool, i64), Errno> {
    let (_, read) = clock_adjtime(&Timex::READ)?;
    Ok((read.status.contains(TimexStatus::UNSYNC), read.maxerror))
}

/// How a wait for the clock ended, but in a failure: said as each program
/// says its lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Waited {
    /// The kernel says the clock is synchronised, within `maximum_error`
    /// microseconds.
    Synchronised {
        /// The kernel's maximum error, in microseconds.
        maximum_error: i64,
    },
    /// Not synchronised, and the time service said that nothing this
    /// machine reaches can set the clock ([`UNSETTABLE`]): ended at once.
    Unsettable,
    /// Not synchronised when the wait's time, `within`, was up.
    Elapsed {
        /// How long it waited.
        within: Duration,
    },
}

impl Waited {
    /// Whether the kernel said the clock is synchronised.
    #[must_use]
    pub const fn synchronised(self) -> bool {
        matches!(self, Self::Synchronised { .. })
    }

    /// Whether its end is said as a warning -- the clock not synchronised
    /// -- rather than as information: the one rule both programs that wait
    /// say a wait's end by. A wait that failed ([`Error`]) is an error.
    #[must_use]
    pub const fn warning(self) -> bool {
        !self.synchronised()
    }
}

impl std::fmt::Display for Waited {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Synchronised { maximum_error } => write!(
                f,
                "the clock is synchronised, within {maximum_error} microseconds"
            ),
            Self::Unsettable => f.write_str(
                "the clock is not synchronised, and nothing this machine reaches can set it: no \
                 server to ask, and no hypervisor's clock (`atomos-time status` says why)",
            ),
            Self::Elapsed { within } => write!(
                f,
                "the clock is not synchronised after {} s: no source met the quorum yet",
                within.as_secs()
            ),
        }
    }
}

atomos_error::error! {
    /// Why a wait for the clock failed: never taken for a clock synchronised.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// The kernel would not say how the clock stands.
        #[error("the kernel would not say how the clock stands")]
        Unread(#[source] Errno),
        /// The clock's changes could not be watched ([`Watched::of`]).
        #[error("the clock's changes could not be watched")]
        Unwatched(#[source] Errno),
        /// The clock's changes could not be waited for ([`Woken::woken`]).
        #[error("the clock's changes could not be waited for")]
        Unwaited(#[source] Errno),
        /// What the clock's changes told could not be read
        /// ([`Woken::woken`]): the kernel's answer to the read, or events it
        /// told that are not whole.
        #[error("what the clock's changes told could not be read")]
        Unheard(#[source] Unreadable),
    }
}

/// The kernel asked by `read` -- whether the clock is marked
/// unsynchronised, and its maximum error -- until it says the clock is
/// synchronised ([`atomos_syscall::time::synchronised`]), asked first and
/// then again each time `woken` says something happened that may have
/// changed it ([`Watched`]); or until `within` is up
/// ([`Waited::Elapsed`]), or the time service said that nothing can set
/// the clock ([`Waited::Unsettable`]).
///
/// # Errors
///
/// [`Error::Unread`], or [`Woken::woken`]'s.
pub fn wait(
    within: Duration,
    read: &mut dyn FnMut() -> Result<(bool, i64), Errno>,
    woken: &mut dyn Woken,
) -> Result<Waited, Error> {
    let started = Instant::now();
    loop {
        let (unsynchronised, maximum_error) = read().map_err(Error::Unread)?;
        if atomos_syscall::time::synchronised(unsynchronised, maximum_error) {
            return Ok(Waited::Synchronised { maximum_error });
        }
        if !woken.settable() {
            return Ok(Waited::Unsettable);
        }
        let left = within.saturating_sub(started.elapsed());
        if !woken.woken(left)? {
            return Ok(Waited::Elapsed { within });
        }
    }
}

/// [`wait`] on the machine, woken by the events of `directory`, the time
/// service's runtime directory, and of the clock: watched before the
/// kernel is asked the first time, so that nothing between is missed.
///
/// # Errors
///
/// [`Error::Unwatched`], or [`wait`]'s.
pub fn wait_on(
    directory: &Path,
    within: Duration,
    read: &mut dyn FnMut() -> Result<(bool, i64), Errno>,
) -> Result<Waited, Error> {
    let mut watched = Watched::of(directory).map_err(Error::Unwatched)?;
    wait(within, read, &mut watched)
}

/// [`wait_on`] on the machine: woken by the time service's runtime
/// directory, where its status record lies ([`crate::FILE`]), and by the
/// clock set, the kernel asked as every reader of the clock's state asks it
/// ([`synchronisation`]). What `atomos-time wait SECONDS` waits by, and the
/// updater's check of the minimum version, in its own process, where its
/// verdict needs a clock its keeper set (decision 0078): the one wait for
/// the clock.
///
/// # Errors
///
/// [`wait_on`]'s.
pub fn on_the_machine(within: Duration) -> Result<Waited, Error> {
    let status = Path::new(crate::FILE);
    wait_on(
        status.parent().unwrap_or(status),
        within,
        &mut synchronisation,
    )
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_syscall::time::Timespec;
    use atomos_syscall_process::Errno;
    use atomos_testkit::timeout::Timeout;

    use super::{MARKER, UNSETTABLE, Watched, Woken as _};

    /// Every waking `watched` holds now, let go: how many there were.
    fn wakings(watched: &mut Watched) -> usize {
        let mut woken = 0;
        while watched.woken(Duration::ZERO).expect("woken") {
            woken += 1;
        }
        woken
    }

    /// Verifies: REQ-TIME-41, REQ-TIME-164. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_marker_made_after_the_watch_wakes_the_waiter_once() {
        let root = tempfile::tempdir().expect("a directory");
        let directory = root.path().join("atomos-time");
        std::fs::create_dir(&directory).expect("made");
        let mut watched = Watched::of(&directory).expect("watched");
        assert!(!watched.woken(Duration::ZERO).expect("asked"));
        std::fs::write(directory.join(MARKER), "").expect("marked");
        assert!(watched.woken(Duration::ZERO).expect("woken"));
        // Its events read and let go together: nothing more to wake by.
        assert!(!watched.woken(Duration::ZERO).expect("asked"));
    }

    /// Verifies: REQ-TIME-164. Technique: scenario, state-transition. Oracle: specification.
    #[test]
    fn a_directory_made_after_the_watch_and_made_again_is_watched_as_it_comes() {
        // The time service not started yet, then started, stopped -- its
        // runtime directory taken away -- and started again.
        let root = tempfile::tempdir().expect("a directory");
        let directory = root.path().join("atomos-time");
        let mut watched = Watched::of(&directory).expect("watched");
        for _ in 0..2 {
            std::fs::create_dir(&directory).expect("made");
            assert!(wakings(&mut watched) > 0);
            std::fs::write(directory.join(MARKER), "").expect("marked");
            assert!(wakings(&mut watched) > 0);
            std::fs::remove_file(directory.join(MARKER)).expect("taken away");
            std::fs::remove_dir(&directory).expect("taken away");
            wakings(&mut watched);
        }
    }

    /// Verifies: REQ-TIME-42. Technique: state-transition. Oracle: specification.
    #[test]
    fn the_word_that_nothing_can_set_the_clock_is_read_and_withdrawn() {
        let root = tempfile::tempdir().expect("a directory");
        let directory = root.path().join("atomos-time");
        std::fs::create_dir(&directory).expect("made");
        let mut watched = Watched::of(&directory).expect("watched");
        assert!(watched.settable());
        std::fs::write(directory.join(UNSETTABLE), "").expect("marked");
        // Its marker made wakes the waiter, which then reads it.
        assert!(watched.woken(Duration::ZERO).expect("woken"));
        assert!(!watched.settable());
        std::fs::remove_file(directory.join(UNSETTABLE)).expect("withdrawn");
        assert!(watched.settable());
    }

    /// Verifies: REQ-TIME-41. Technique: state-transition. Oracle: specification.
    #[test]
    fn the_clock_set_or_the_timer_run_out_wakes_the_waiter_and_arms_it_again() {
        // A timer that ran out already stands for the clock set: both are
        // read and armed again alike. Armed again for a moment past, it
        // wakes again. The directory and its parent are the test's own, so
        // that the timer alone wakes the waiter -- no other test's file in
        // the shared temporary directory -- and the kernel's expiry, due
        // at once but run on its own interrupt, is waited for within a
        // bound, not taken by chance.
        let root = tempfile::tempdir().expect("a directory");
        let directory = root.path().join("atomos-time");
        std::fs::create_dir(&directory).expect("made");
        let mut watched = Watched::expiring(
            &directory,
            Timespec {
                tv_sec: 1,
                tv_nsec: 0,
            },
        )
        .expect("watched");
        assert!(watched.woken(Timeout::Answer.duration()).expect("woken"));
        assert!(
            watched
                .woken(Timeout::Answer.duration())
                .expect("woken again")
        );
    }

    /// Verifies: REQ-TIME-41, REQ-TIME-200. Technique: partition. Oracle: specification.
    #[test]
    fn a_timer_with_nothing_to_read_is_armed_again_as_one_cancelled() {
        // The kernel answers a cancelled timer's read (`ECANCELED`, the
        // clock set) and an empty one's (`EAGAIN`) alike with no count:
        // neither is a failure, and the waiter is armed again. A test
        // cannot set the clock; a timer far off has nothing to read.
        let root = tempfile::tempdir().expect("a directory");
        let mut watched = Watched::of(&root.path().join("atomos-time")).expect("watched");
        assert_eq!(watched.rearmed(), Ok(()));
        // Armed again for the far future: it wakes nobody.
        assert!(!watched.woken(Duration::ZERO).expect("asked"));
    }

    /// Verifies: REQ-TIME-200. Technique: fault-injection. Oracle: specification.
    #[test]
    fn nothing_is_watched_where_the_runtime_directory_s_parent_is_not() {
        let root = tempfile::tempdir().expect("a directory");
        assert_eq!(
            Watched::of(&root.path().join("missing").join("atomos-time")).err(),
            Some(Errno::NOENT)
        );
    }
}
