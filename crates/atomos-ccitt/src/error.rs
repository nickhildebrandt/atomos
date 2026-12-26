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
    /// The data ended inside a code, where no end of the image may be.
    #[error("the CCITT data ends inside a code")]
    UnexpectedEnd,
    /// The data holds a bit pattern that is no code of T.4 or T.6 where
    /// it stands.
    #[error("the CCITT data holds a pattern that is no code where it stands")]
    InvalidCode,
    /// More damaged rows followed one another than
    /// `/DamagedRowsBeforeError` tolerates (ISO 32000-2 table 11).
    #[error("the CCITT data has more damaged rows in a row than /DamagedRowsBeforeError tolerates")]
    DamagedRows,
    /// The budget or the request stopped the decode.
    #[error("the CCITT decode was stopped")]
    Stopped(#[from] Stop),
}
