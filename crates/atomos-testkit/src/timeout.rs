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
//! -- and a bound asserted on what the code took. The `lint` stage's rule
//! C-TEST-35 holds the line, against `ci/test-durations.tsv`.

use std::time::Duration;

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
    /// A program run on a software processor comes up, answers or ends: a
    /// machine under QEMU boots to where it says so -- its test daemon's
    /// summary, a prompt, a screen -- answers over its network, or powers
    /// off; a program under Valgrind's memcheck says it serves, or ends
    /// (`retained::WITHIN`): five minutes.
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
    /// `atomos test`'s long run through to its verdict: a machine living
    /// eight hours on the real clock beside its neighbours, its boot and
    /// its rounds of claims before and after them in the hour left -- nine
    /// hours, its limit (the coordinator's ruling of 2026-12-31 on the
    /// eight-hour router).
    LongRun,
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
            Self::LongRun => Duration::from_hours(9),
        }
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
            Timeout::LongRun,
        ];
        for pair in categories.windows(2) {
            assert!(pair[0].duration() < pair[1].duration(), "{pair:?}");
        }
        assert_eq!(Duration::from(Timeout::Boot), Duration::from_mins(5));
    }

    #[test]
    fn a_test_without_a_category_gets_the_strictest() {
        assert_eq!(Timeout::default(), Timeout::Answer);
        assert_eq!(Timeout::default().duration(), Duration::from_secs(30));
    }

    /// Requirement: a launch's patience given as a category is held as the
    /// waited program's own time, and the one runner is told the category's
    /// bound as the patience a program ran past. Technique: example, the
    /// test's own process as the waited program. Oracle: the category's
    /// duration.
    #[test]
    fn a_launch_s_patience_by_category_is_told_as_the_category_s_bound() {
        use atomos_qemu::launch::Patience as _;

        let waiting = Timeout::Answer.begun(std::process::id());
        assert_eq!(waiting.within(), Timeout::Answer.duration());
    }
}
