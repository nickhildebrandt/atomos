// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The wall clock's timer descriptor of a loop, which ends its wait at the
//! earliest moment its timers of the wall clock ([`TimerClock::Realtime`])
//! wait for: a `CLOCK_REALTIME` timerfd armed for that moment itself
//! (`TFD_TIMER_ABSTIME`), so that a clock set forward past it brings it due
//! at once, and cancelled as the clock is set (`TFD_TIMER_CANCEL_ON_SET`),
//! which its read tells as the kernel's `ECANCELED` (`timerfd_create(2)`)
//! -- every timer of the wall clock is then told, for its owner to ask
//! again what it waits for (decision 0149 §4, as amended 2026-12-31).
//!
//! [`TimerClock::Realtime`]: crate::TimerClock::Realtime

use std::os::fd::OwnedFd;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use atomos_syscall::time::{
    self, Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec,
};
use atomos_syscall_process::Errno;

use crate::Error;

/// No time: a timer disarmed.
const NOUGHT: Timespec = Timespec {
    tv_sec: 0,
    tv_nsec: 0,
};

/// What a read of the wall clock's descriptor told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Read {
    /// Its moment came: the timers due by the clock now are due.
    Fired,
    /// The clock was set while it was armed: every timer of it is told.
    Set,
    /// Nothing yet.
    Nothing,
}

/// The wall clock's timer descriptor, and the moment it is armed for,
/// until it fires or the clock is set.
#[derive(Debug)]
pub(crate) struct Wall<K = OwnedFd> {
    descriptor: K,
    armed: Option<SystemTime>,
}

/// What the wall clock's descriptor is asked: the kernel's, or a test's
/// model of it.
pub(crate) trait Kernel {
    /// Armed for the moment `at`, cancelled as the clock is set; disarmed
    /// for none.
    fn set(&self, at: Option<Timespec>) -> Result<(), Errno>;

    /// Its expiry read: `EAGAIN` before it, `ECANCELED` where the clock
    /// was set while it was armed.
    fn read(&self) -> Result<(), Errno>;
}

impl Kernel for OwnedFd {
    fn set(&self, at: Option<Timespec>) -> Result<(), Errno> {
        let flags = at.map_or(TimerfdTimerFlags::empty(), |_| {
            TimerfdTimerFlags::ABSTIME | TimerfdTimerFlags::CANCEL_ON_SET
        });
        let setting = Itimerspec {
            it_interval: NOUGHT,
            it_value: at.unwrap_or(NOUGHT),
        };
        time::timerfd_settime(self, flags, &setting)
    }

    fn read(&self) -> Result<(), Errno> {
        atomos_syscall::io::read(self, &mut [0; 8]).map(|_| ())
    }
}

impl Wall {
    /// A new descriptor of the wall clock, disarmed, not waiting.
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`] of `timerfd_create`.
    pub(crate) fn new() -> Result<Self, Error> {
        let descriptor = time::timerfd_create(TimerfdClockId::Realtime, TimerfdFlags::NONBLOCK)
            .map_err(Error::kernel("timerfd_create"))?;
        Ok(Self {
            descriptor,
            armed: None,
        })
    }

    /// The descriptor, for the epoll set.
    pub(crate) const fn descriptor(&self) -> &OwnedFd {
        &self.descriptor
    }
}

impl<K: Kernel> Wall<K> {
    /// Armed for `next`, or disarmed for none, where it is not so already:
    /// whether the clock was set since it was last armed, as the kernel
    /// may say as it is armed again.
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`] of `timerfd_settime`.
    pub(crate) fn arm(&mut self, next: Option<SystemTime>) -> Result<bool, Error> {
        if self.armed == next {
            return Ok(false);
        }
        let set = match self.descriptor.set(next.map(timespec)) {
            Ok(()) => false,
            Err(Errno::CANCELED) => true,
            Err(errno) => return Err(Error::kernel("timerfd_settime")(errno)),
        };
        self.armed = next;
        Ok(set)
    }

    /// What it tells, read: once it fired or the clock was set, armed for
    /// nothing until it is armed again.
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`] of `read`.
    pub(crate) fn read(&mut self) -> Result<Read, Error> {
        let read = match self.descriptor.read() {
            Ok(()) => Read::Fired,
            Err(Errno::AGAIN) => return Ok(Read::Nothing),
            Err(Errno::CANCELED) => Read::Set,
            Err(errno) => return Err(Error::kernel("read")(errno)),
        };
        self.armed = None;
        Ok(read)
    }
}

/// `at` as the kernel's moment of the wall clock: a moment before 1970,
/// or 1970 itself -- which arms nothing --, a nanosecond after it, long
/// past, so that it is due at once.
fn timespec(at: SystemTime) -> Timespec {
    let since = at.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
    Timespec::from(since.max(Duration::from_nanos(1)))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use atomos_syscall::time::Timespec;
    use atomos_syscall_process::Errno;

    use super::{Kernel, Read, Wall, timespec};

    /// A model of the kernel's descriptor: what it was last armed for, and
    /// what its next read and setting answer.
    #[derive(Debug, Default)]
    struct Model {
        armed: RefCell<Vec<Option<Timespec>>>,
        reads: RefCell<Vec<Result<(), Errno>>>,
        set_answer: RefCell<Option<Errno>>,
    }

    impl Kernel for Model {
        fn set(&self, at: Option<Timespec>) -> Result<(), Errno> {
            self.armed.borrow_mut().push(at);
            self.set_answer.borrow_mut().take().map_or(Ok(()), Err)
        }

        fn read(&self) -> Result<(), Errno> {
            self.reads.borrow_mut().pop().unwrap_or(Err(Errno::AGAIN))
        }
    }

    fn wall() -> Wall<Model> {
        Wall {
            descriptor: Model::default(),
            armed: None,
        }
    }

    /// Verifies: decision 0149 §4 as amended 2026-12-31 (one timer on a
    /// chosen clock, the wall clock among them: its moment absolute, a set
    /// of the clock told). Technique: state transition over the
    /// descriptor's answers. Oracle: specification, `timerfd_create(2)`:
    /// a read before the moment is `EAGAIN`, after it eight bytes, and
    /// `ECANCELED` once the clock was set while it was armed with
    /// `TFD_TIMER_CANCEL_ON_SET`.
    #[test]
    fn the_wall_clock_s_descriptor_tells_its_moment_and_a_set_of_the_clock_apart() {
        let moment = SystemTime::now();
        let mut wall = wall();
        // Armed once for a moment, not again for the same one.
        assert_eq!(wall.arm(Some(moment)).ok(), Some(false));
        assert_eq!(wall.arm(Some(moment)).ok(), Some(false));
        assert_eq!(*wall.descriptor.armed.borrow(), [Some(timespec(moment))]);
        // Nothing yet; then its moment; armed again for it after.
        assert_eq!(wall.read().ok(), Some(Read::Nothing));
        wall.descriptor.reads.borrow_mut().push(Ok(()));
        assert_eq!(wall.read().ok(), Some(Read::Fired));
        assert_eq!(wall.armed, None);
        assert_eq!(wall.arm(Some(moment)).ok(), Some(false));
        // The clock set while it was armed: told as a set, not its moment.
        wall.descriptor
            .reads
            .borrow_mut()
            .push(Err(Errno::CANCELED));
        assert_eq!(wall.read().ok(), Some(Read::Set));
        assert_eq!(wall.armed, None);
        // Said as it is armed again, which the kernel may say too.
        *wall.descriptor.set_answer.borrow_mut() = Some(Errno::CANCELED);
        assert_eq!(wall.arm(Some(moment)).ok(), Some(true));
        assert_eq!(wall.armed, Some(moment));
        // Disarmed for none; any other refusal is the kernel's error.
        assert_eq!(wall.arm(None).ok(), Some(false));
        assert_eq!(wall.descriptor.armed.borrow().last(), Some(&None));
        *wall.descriptor.set_answer.borrow_mut() = Some(Errno::INVAL);
        assert!(wall.arm(Some(moment)).is_err());
        wall.descriptor.reads.borrow_mut().push(Err(Errno::BADF));
        assert!(wall.read().is_err());
    }

    /// Verifies: decision 0149 §4 as amended 2026-12-31. Technique:
    /// boundary values of the moment. Oracle: specification,
    /// `timerfd_settime(2)`: an absolute moment of nought disarms the
    /// timer, one already passed expires at once.
    #[test]
    fn a_moment_at_or_before_1970_is_due_at_once_rather_than_never() {
        let nanosecond = Timespec::from(Duration::from_nanos(1));
        assert_eq!(timespec(UNIX_EPOCH), nanosecond);
        let before = UNIX_EPOCH.checked_sub(Duration::from_secs(1));
        assert_eq!(before.map(timespec), Some(nanosecond));
        let later = UNIX_EPOCH + Duration::from_secs(2);
        assert_eq!(timespec(later), Timespec::from(Duration::from_secs(2)));
    }
}
