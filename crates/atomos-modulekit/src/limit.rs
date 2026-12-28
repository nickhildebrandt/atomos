// SPDX-License-Identifier: Apache-2.0

//! How long a step may take (decision 0051, Q-303).
//!
//! Every step declares its own limit; there is no default to fall back on.
//! A limit under an hour is a number of seconds. An hour or more is a long
//! limit, and a long limit carries the reason it is that long, so that each
//! is justified where it is set and can be listed where it is read.

use std::fmt;
use std::time::Duration;

/// The longest a limit may be without a reason: just under an hour.
const SHORT: u64 = 3599;

/// How long a step may take before the build ends it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Limit {
    seconds: u64,
    why: Option<&'static str>,
}

impl Limit {
    /// A limit under an hour. A constant of an hour or more does not
    /// compile; those are [`Limit::long`].
    ///
    /// # Panics
    ///
    /// At compile time, in a constant, for zero seconds or an hour or more;
    /// at run time otherwise.
    #[must_use]
    pub const fn seconds(seconds: u64) -> Self {
        assert!(seconds > 0, "a limit of no time ends every step");
        assert!(
            seconds <= SHORT,
            "a limit of an hour or more is Limit::long, with its reason"
        );
        Self { seconds, why: None }
    }

    /// A limit of minutes, under an hour.
    ///
    /// # Panics
    ///
    /// As [`Limit::seconds`].
    #[must_use]
    pub const fn minutes(minutes: u64) -> Self {
        Self::seconds(minutes * 60)
    }

    /// A limit of an hour or more, and why the step needs it.
    ///
    /// # Panics
    ///
    /// For less than an hour, which is [`Limit::seconds`], or no reason.
    #[must_use]
    pub const fn long(seconds: u64, why: &'static str) -> Self {
        assert!(seconds > SHORT, "under an hour is Limit::seconds");
        assert!(!why.is_empty(), "a long limit says why");
        Self {
            seconds,
            why: Some(why),
        }
    }

    /// The same limit and so much more, for work that grows with what a
    /// step is asked to do -- the packages it installs. What is added keeps
    /// the reason of a long limit; a short one that grows past an hour says
    /// it grew.
    #[must_use]
    pub fn and(self, more: Duration) -> Self {
        // Rounded up, as a limit is.
        let more = more.as_secs() + u64::from(more.subsec_nanos() > 0);
        let seconds = self.seconds.saturating_add(more);
        Self {
            seconds,
            why: self.why.or_else(|| {
                (seconds > SHORT).then_some("grown past an hour by what the step installs")
            }),
        }
    }

    /// How long.
    #[must_use]
    pub const fn duration(self) -> Duration {
        Duration::from_secs(self.seconds)
    }

    /// Why a long limit is long; nothing for one under an hour.
    #[must_use]
    pub const fn why(self) -> Option<&'static str> {
        self.why
    }
}

impl fmt::Display for Limit {
    /// The limit as a span, by the one writer of a duration: `1 min 30 s`,
    /// `2 h`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Spoken(self.duration()).fmt(f)
    }
}

/// A span of time said as a limit is -- whole seconds, the nearest -- by
/// the one writer of a duration, so that a report that names a limit names
/// every other time beside it alike.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Spoken(pub Duration);

impl fmt::Display for Spoken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let nearest = self.0.as_secs() + u64::from(self.0.subsec_millis() >= 500);
        f.write_str(&atomos_time_notation::duration::span(
            Duration::from_secs(nearest),
            atomos_time_notation::duration::Precision::Seconds,
            &atomos_gettext::English,
            '.',
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Limit, Spoken};

    #[test]
    fn a_limit_says_how_long_and_why_only_when_long() {
        const SHORT: Limit = Limit::seconds(90);
        assert_eq!(SHORT.duration(), Duration::from_secs(90));
        assert_eq!(SHORT.why(), None);
        assert_eq!(SHORT.to_string(), "1\u{a0}min 30\u{a0}s");
        assert_eq!(Limit::minutes(2).to_string(), "2\u{a0}min");
        assert_eq!(Limit::seconds(30).to_string(), "30\u{a0}s");

        let long = Limit::long(2 * 3600, "a toolchain built from source");
        assert_eq!(long.why(), Some("a toolchain built from source"));
        assert_eq!(long.to_string(), "2\u{a0}h");
    }

    /// Any span of time is said as a limit is, to the nearest second, so a
    /// report puts it beside one alike.
    #[test]
    fn a_span_of_time_is_said_as_a_limit_is() {
        let said = |millis| Spoken(Duration::from_millis(millis)).to_string();
        assert_eq!(said(2_280_000), "38\u{a0}min");
        assert_eq!(said(2_550_000), "42\u{a0}min 30\u{a0}s");
        assert_eq!(
            said(2_599_600),
            "43\u{a0}min 20\u{a0}s",
            "the nearest second"
        );
        assert_eq!(said(499), "0\u{a0}s");
        assert_eq!(said(500), "1\u{a0}s");
        assert_eq!(said(7_380_000), "2\u{a0}h 3\u{a0}min");
        assert_eq!(said(90_000), Limit::seconds(90).to_string());
    }

    #[test]
    fn a_limit_grows_with_the_work_and_says_so_past_an_hour() {
        let grown = Limit::minutes(1).and(Duration::from_secs(30));
        assert_eq!(grown.duration(), Duration::from_secs(90));
        assert_eq!(grown.why(), None);

        let past = Limit::minutes(59).and(Duration::from_secs(120));
        assert_eq!(
            past.why(),
            Some("grown past an hour by what the step installs")
        );

        let long = Limit::long(3600, "why").and(Duration::from_secs(60));
        assert_eq!(long.why(), Some("why"));
    }

    #[test]
    #[should_panic(expected = "Limit::long")]
    fn an_hour_needs_a_reason() {
        let _ = Limit::seconds(std::hint::black_box(3600));
    }

    #[test]
    #[should_panic(expected = "no time")]
    fn no_time_is_no_limit() {
        let _ = Limit::seconds(std::hint::black_box(0));
    }

    #[test]
    #[should_panic(expected = "says why")]
    fn a_long_limit_without_a_reason_is_refused() {
        let _ = Limit::long(std::hint::black_box(7200), "");
    }

    #[test]
    #[should_panic(expected = "Limit::seconds")]
    fn a_long_limit_under_an_hour_is_refused() {
        let _ = Limit::long(std::hint::black_box(60), "why");
    }
}
