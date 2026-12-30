// SPDX-License-Identifier: Apache-2.0

//! A leg of the long run as a line (Q-266 as the owner widened it on
//! 2026-12-20, roadmap M0.78): `atomos test` tells the daemon of a machine on
//! the virtual clock to live a span of the machine's own time ([`asked`]),
//! and the daemon says how much of it passed by the machine's own clock
//! once it has ([`Lived::written`]), which `atomos test` reads
//! ([`Lived::read`]). The span is the machine's, measured where only the
//! machine keeps it: its clock leaps to its next timer whenever it idles,
//! and no clock outside it keeps pace (measurement 0108). Two sides hold one
//! line, so it is said here once.
//!
//! The asked span is whole seconds, one to [`LONGEST`]; what passed is in
//! hundredths of a second, as `/proc/uptime` says the machine's time since
//! it booted: `TESTD lived <seconds asked> <hundredths passed>`, or
//! `TESTD lived failed` and after a tab why it could not be measured.
//!
//! ```
//! use atomos_test_world::lived::{Lived, asked};
//!
//! assert_eq!(asked(3600), "live 3600");
//! let lived = Lived { asked: 3600, passed: 360_012 };
//! assert_eq!(lived.written(), "TESTD lived 3600 360012");
//! assert_eq!(Lived::read(&lived.written()), Some(Ok(lived)));
//! ```

use std::time::Duration;

/// The word the line asks a leg by.
pub const VERB: &str = "live";

/// The longest leg the line asks for: the long run's whole span, 36 hours
/// of the machine's own (Q-266), in seconds.
pub const LONGEST: u64 = 36 * 3600;

/// What the daemon says begins with.
const SAID: &str = "TESTD lived ";

/// What it says where the span could not be measured.
const FAILED: &str = "failed\t";

/// A leg lived: the span asked, and how much of the machine's own time
/// passed meanwhile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lived {
    /// The span asked, in whole seconds.
    pub asked: u64,
    /// The machine's own time that passed, by its clock since it booted, in
    /// hundredths of a second.
    pub passed: u64,
}

/// Why a leg was not lived, as the daemon's line said it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unlived {
    /// The daemon could not measure the leg, and said why after a tab.
    #[error("{0}")]
    Unmeasured(String),
}

impl Lived {
    /// The line the daemon says it in.
    #[must_use]
    pub fn written(&self) -> String {
        format!("{SAID}{} {}", self.asked, self.passed)
    }

    /// The line the daemon says where the span could not be measured, and
    /// why: a line break in why made a space, so that it stays one line.
    #[must_use]
    pub fn failed(why: &str) -> String {
        format!("{SAID}{FAILED}{}", why.replace(['\n', '\r'], " "))
    }

    /// The leg `line` says was lived, or why it could not be measured --
    /// none where it is no such line. A line is read from where it says
    /// `TESTD lived`, as a serial console may have written something before
    /// it on the same line.
    ///
    /// # Errors
    ///
    /// [`Unlived::Unmeasured`], inside the answer, where the daemon said it
    /// could not measure the leg.
    #[must_use]
    pub fn read(line: &str) -> Option<Result<Self, Unlived>> {
        let line = line.trim_end_matches(['\r', '\n']);
        let rest = &line[line.find(SAID)? + SAID.len()..];
        if let Some(why) = rest.strip_prefix(FAILED) {
            return Some(Err(Unlived::Unmeasured(why.to_owned())));
        }
        let (asked, passed) = rest.split_once(' ')?;
        Some(Ok(Self {
            asked: span(asked)?,
            passed: decimal(passed)?,
        }))
    }

    /// The machine's own time that passed.
    #[must_use]
    pub fn duration(&self) -> Duration {
        Duration::from_millis(self.passed.saturating_mul(10))
    }

    /// Whether at least the span asked passed.
    #[must_use]
    pub fn whole(&self) -> bool {
        self.passed >= self.asked.saturating_mul(100)
    }
}

/// Whether `line` is the daemon's answer to a leg, as it begins: one to
/// read ([`Lived::read`]), which may not read as a leg -- what `atomos
/// test` waits for, so that an answer it cannot read is said, never waited
/// past.
#[must_use]
pub fn answers(line: &str) -> bool {
    line.contains(SAID)
}

/// The line asking the daemon to live `seconds` of the machine's own time.
#[must_use]
pub fn asked(seconds: u64) -> String {
    format!("{VERB} {seconds}")
}

/// The span `seconds` names, where it is one the line may ask for: whole
/// seconds, one to [`LONGEST`].
#[must_use]
pub fn span(seconds: &str) -> Option<u64> {
    decimal(seconds).filter(|seconds| (1..=LONGEST).contains(seconds))
}

/// `digits` as a number, where it is ASCII digits alone.
fn decimal(digits: &str) -> Option<u64> {
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{LONGEST, Lived, Unlived, answers, asked, span};

    /// Verifies: REQ-TEST-890. Technique: boundary. Oracle: specification
    /// (docs/boot/testd.md, "Asked on its line").
    #[test]
    fn a_span_is_whole_seconds_from_one_to_the_long_run_s_whole() {
        assert_eq!(span("1"), Some(1));
        assert_eq!(span("129600"), Some(LONGEST));
        for refused in ["0", "129601", "", "-1", "+5", "1.5", " 5", "5 ", "x"] {
            assert_eq!(span(refused), None, "{refused:?}");
        }
        assert_eq!(asked(LONGEST), "live 129600");
    }

    /// Verifies: REQ-TEST-890. Technique: partition. Oracle: specification:
    /// a measured leg, one
    /// that could not be measured, and lines that are neither.
    #[test]
    fn a_leg_is_read_as_it_was_said_and_nothing_else_is_a_leg() {
        assert_eq!(
            Lived::read("[  12.5] TESTD lived 600 60003\r\n"),
            Some(Ok(Lived {
                asked: 600,
                passed: 60_003
            }))
        );
        assert_eq!(
            Lived::read(&Lived::failed("/proc/uptime: gone\nfor good")),
            Some(Err(Unlived::Unmeasured(
                "/proc/uptime: gone for good".to_owned()
            )))
        );
        assert!(answers("[ 3.0] TESTD lived 600"));
        assert!(!answers("TESTD woken a.service 1 2 3 4 5"));
        for other in [
            "TESTD woken a.service 1 2 3 4 5",
            "TESTD lived 600",
            "TESTD lived 0 5",
            "TESTD lived 600 x",
            "TESTD lived 600 -5",
            "TESTD lived",
        ] {
            assert_eq!(Lived::read(other), None, "{other:?}");
        }
    }

    /// Verifies: REQ-TEST-890. Technique: boundary. Oracle: specification:
    /// whole where at least
    /// the hundredths of the seconds asked passed.
    #[test]
    fn a_leg_is_whole_where_its_span_passed_and_its_time_is_its_hundredths() {
        let lived = |passed| Lived { asked: 60, passed };
        assert!(lived(6_000).whole());
        assert!(lived(6_001).whole());
        assert!(!lived(5_999).whole());
        assert_eq!(lived(6_001).duration().as_millis(), 60_010);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-TEST-890. Technique: property (round trip). Oracle:
        /// the written line read back is the leg it was written from.
        #[test]
        fn every_leg_is_read_back_as_it_was_written(
            asked in 1..=LONGEST,
            passed in any::<u64>(),
        ) {
            let lived = Lived { asked, passed };
            prop_assert_eq!(Lived::read(&lived.written()), Some(Ok(lived)));
        }
    }
}
