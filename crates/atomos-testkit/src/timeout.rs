// SPDX-License-Identifier: Apache-2.0

//! How long a test waits for something before it fails: a [`Timeout`], one of
//! a few categories named for what is waited for, never a literal (§7, §5d
//! rule 35).
//!
//! A timeout is a bound whose end fails the test: a test that passes never
//! reaches it, so a category's value is the longest any test of it was given
//! when the categories came in, and no test's bound is shorter than it was.
//! A test given less before waits up to its category's value now before it
//! fails -- a wait of five seconds moved onto [`Timeout::Answer`] fails after
//! thirty -- which makes no failing test pass, only a failure slower to say
//! so. A test without a category gets the strictest, [`Timeout::default`].
//!
//! What is not a timeout stays a literal where it is: a pause the test makes
//! (`sleep`), a duration handed to the code under test, a time computed with,
//! a window whose end is what the test expects -- nothing arrives within it
//! -- and a bound asserted on what the code took. The `contract` stage holds
//! the line, against `ci/test-durations.tsv`.

use std::os::fd::OwnedFd;
use std::time::Duration;

use atomos_syscall::time::{
    Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec, timerfd_create,
    timerfd_settime,
};

/// What a test waits for, each with the longest it waits before it fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum Timeout {
    /// Something already running on this machine answers: a socket, a
    /// channel from a thread, the bus, a server of the test's own. Half a
    /// minute; the strictest, and the default.
    #[default]
    Answer,
    /// A program or a server the test starts on this machine listens, comes
    /// up or runs through: a minute.
    Start,
    /// A machine under QEMU boots to where it says so -- its test daemon's
    /// summary, a prompt, a screen -- answers over its network, or powers
    /// off: five minutes.
    Boot,
    /// An image built from the cache the tests share, and written where it
    /// is installed: `atomos install`, which builds the machine before it
    /// writes its disks -- OpenZFS compiled for the kernel first where the
    /// shared cache holds none yet, which took from 1 min 56 s to 5 min
    /// 23 s on the stage-3 hosts and the build machines (2026-12), and the
    /// rest of a build a minute or two: ten minutes.
    Build,
    /// A machine through a scenario after its boot: disturbed and answering
    /// again, dialling its provider, probing another machine, its breakers
    /// run: a quarter of an hour.
    Scenario,
    /// `atomos test` through to its verdict: each machine of a project
    /// built, booted beside the prober and the stand-ins, every claim asked
    /// from inside and from every network, disturbed and broken -- a
    /// [`Self::Build`], a [`Self::Boot`] and a [`Self::Scenario`] for each
    /// machine and each disturbance, one after another: three hours. Such a
    /// run had no bound of its own but the effect stage's until 2026-12-20,
    /// when it was given a quarter of an hour and every router's run ended
    /// there. The longest a test of one such run took whole on the release
    /// lane (atomos-build4, 21 tests at once, 2026-12-20) was 4825 s, the
    /// threat-feed gateway's: three hours is a little over twice that. A
    /// test of several runs -- the pairwise variants, 16 693 s for all of
    /// them, two at a time -- bounds each run by it, not the test.
    Acceptance,
}

impl Timeout {
    /// How long it is.
    #[must_use]
    pub const fn duration(self) -> Duration {
        match self {
            Self::Answer => Duration::from_secs(30),
            Self::Start => Duration::from_mins(1),
            Self::Boot => Duration::from_mins(5),
            Self::Build => Duration::from_mins(10),
            Self::Scenario => Duration::from_mins(15),
            Self::Acceptance => Duration::from_hours(3),
        }
    }

    /// A timer readable once this bound has passed from now: the end of a
    /// wait a test gives no bound of its own, beside what it waits on, so
    /// that a wait that returned at once is told from one that waited the
    /// bound out by which of the two is ready -- never by the clock.
    ///
    /// # Panics
    ///
    /// Where the kernel makes or sets no timer.
    #[must_use]
    pub fn timer(self) -> OwnedFd {
        let timer =
            timerfd_create(TimerfdClockId::Monotonic, TimerfdFlags::CLOEXEC).expect("a timer");
        let setting = Itimerspec {
            it_interval: Timespec::from(Duration::ZERO),
            it_value: Timespec::from(self.duration()),
        };
        timerfd_settime(&timer, TimerfdTimerFlags::empty(), &setting).expect("the timer set");
        timer
    }
}

impl From<Timeout> for Duration {
    fn from(timeout: Timeout) -> Self {
        timeout.duration()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_syscall::event::{PollFd, PollFlags, poll};
    use atomos_syscall::time::Timespec;

    use super::Timeout;

    #[test]
    fn each_category_waits_at_least_as_long_as_the_one_before() {
        let categories = [
            Timeout::Answer,
            Timeout::Start,
            Timeout::Boot,
            Timeout::Build,
            Timeout::Scenario,
            Timeout::Acceptance,
        ];
        for pair in categories.windows(2) {
            assert!(pair[0].duration() < pair[1].duration(), "{pair:?}");
        }
        assert_eq!(Duration::from(Timeout::Boot), Duration::from_mins(5));
    }

    /// Verifies: REQ-BUS-149. Technique: partition. Oracle: specification.
    #[test]
    fn a_bound_s_timer_is_not_readable_before_the_bound() {
        let timer = Timeout::Answer.timer();
        let mut polled = [PollFd::new(&timer, PollFlags::IN)];
        let ready = poll(&mut polled, Some(&Timespec::from(Duration::ZERO))).expect("polled");
        assert_eq!(ready, 0, "readable at once");
    }

    #[test]
    fn a_test_without_a_category_gets_the_strictest() {
        assert_eq!(Timeout::default(), Timeout::Answer);
        assert_eq!(Timeout::default().duration(), Duration::from_secs(30));
    }
}
