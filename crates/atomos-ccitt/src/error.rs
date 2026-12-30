// SPDX-License-Identifier: Apache-2.0
//
// From hayro-ccitt's `error.rs` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the damaged rows and the budget's stop are atomos's own.

//! Why a decode stopped before the image's end.

use atomos_budget::Stop;

/// Why a decode stopped before the image's end. The rows given to the
/// sink before it stand.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The data end inside a code, where no end of the image may be.
    Truncated,
    /// The data holds a bit pattern that is no code of T.4 or T.6 where
    /// it stands.
    InvalidCode,
    /// More damaged rows followed one another than
    /// `/DamagedRowsBeforeError` tolerates (ISO 32000-2 table 11).
    DamagedRows,
    /// The budget or the request stopped the decode.
    Stopped(#[from] Stop),
}

impl Error {
    /// The error's sentence: what it found, in a few words, the same for
    /// every instance of its kind -- the words a caller that keeps only a
    /// static sentence (a PDF image's refusal) says it with; the error's
    /// own text (`Display`) adds what only this instance holds.
    #[must_use]
    pub const fn sentence(&self) -> &'static str {
        match self {
            Self::Truncated => "the CCITT data end inside a code",
            Self::InvalidCode => "the CCITT data hold a pattern that is no code where it stands",
            Self::DamagedRows => {
                "the CCITT data have more damaged rows in a row than /DamagedRowsBeforeError tolerates"
            }
            Self::Stopped(_) => "the CCITT decode was stopped",
        }
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(self.sentence())
    }
}

#[cfg(test)]
mod tests {
    use atomos_budget::{Budget, Limits, Stop};

    use super::Error;

    /// Verifies: REQ-PDF-140. Technique: exhaustive (every kind of error).
    /// Oracle: specification. Each kind says one sentence of its own,
    /// static for every instance: a kind without a field says it as its
    /// text; one with a field says its field in its text, and its sentence
    /// without it.
    #[test]
    fn each_error_says_a_sentence_of_its_own() {
        let stop = Budget::new(Limits {
            bytes: 0,
            work: u64::MAX,
        })
        .reserve(1)
        .map(drop)
        .map_err(Stop::from)
        .expect_err("a budget of no byte refuses one");
        let whole = [
            Error::Truncated,
            Error::InvalidCode,
            Error::DamagedRows,
            Error::Stopped(stop),
        ];
        let mut sentences = std::collections::BTreeSet::new();
        for error in whole {
            assert_eq!(error.to_string(), error.sentence());
            assert!(
                sentences.insert(error.sentence()),
                "{}",
                atomos_error::said(&error)
            );
        }
    }
}
