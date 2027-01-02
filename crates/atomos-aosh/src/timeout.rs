// SPDX-License-Identifier: GPL-2.0-only
//! atomos's own.
//!
//! The bounds the Shell's tests put on what they wait for, each named for
//! what is waited for: a test never writes a wait's bound as a literal
//! duration of its own (CONTRIBUTING §5d rule 35, C-TEST-35), so that every
//! bound is chosen once, here, and a slow machine is answered by changing
//! one category rather than a test.
//!
//! The Shell links nothing of atomos (D-20261223-0532), so it keeps its own
//! categories rather than the test kit's; they are written for the Shell's
//! tests, which wait on threads of the Shell's own process alone.
//!
//! ```
//! use atomos_aosh::timeout::Timeout;
//!
//! assert!(Timeout::Abandon.duration() < Timeout::Answer.duration());
//! ```

use std::time::Duration;

/// What a test of the Shell waits for, each with the longest it waits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Timeout {
    /// A thread of the Shell's own process answers: a background
    /// computation's result signalled (an autosuggestion, the highlighting,
    /// a history search), a condition variable notified. Ten seconds, far
    /// beyond what such work over a test's small input takes, so that only
    /// a thread that never answers fails the test.
    Answer,
    /// How long a debouncer in a test waits on a thread that does not answer
    /// before it gives that thread up and starts the next request on a new
    /// one: half a second, short enough that the test which waits past it
    /// stays quick.
    Abandon,
}

impl Timeout {
    /// How long it is.
    #[must_use]
    pub const fn duration(self) -> Duration {
        match self {
            Self::Answer => Duration::from_secs(10),
            Self::Abandon => Duration::from_millis(500),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Timeout;

    /// Verifies: REQ-SHELL-288. Technique: exhaustive. Oracle: specification.
    ///
    /// Each category is the bound its documentation names, and a debouncer
    /// gives a thread up well before a test stops waiting for an answer.
    #[test]
    fn each_category_is_the_bound_its_documentation_names() {
        assert_eq!(Timeout::Answer.duration().as_millis(), 10_000);
        assert_eq!(Timeout::Abandon.duration().as_millis(), 500);
        assert!(Timeout::Abandon.duration() < Timeout::Answer.duration());
    }
}
