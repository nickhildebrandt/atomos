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
    /// A machine under QEMU boots to where it says so -- its test daemon's
    /// summary, a prompt, a screen -- answers over its network, or powers
    /// off: five minutes.
    Boot,
    /// A machine through a scenario after its boot: disturbed and answering
    /// again, dialling its provider, probing another machine, its breakers
    /// run: a quarter of an hour.
    Scenario,
}

impl Timeout {
    /// How long it is.
    #[must_use]
    pub const fn duration(self) -> Duration {
        match self {
            Self::Answer => Duration::from_secs(30),
            Self::Start => Duration::from_mins(1),
            Self::Boot => Duration::from_mins(5),
            Self::Scenario => Duration::from_mins(15),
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
            Timeout::Scenario,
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
}
