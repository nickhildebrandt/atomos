// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Why a JPEG could not be read or decoded.

use atomos_budget::{Exhausted, Stop};

/// Why a JPEG could not be read or decoded.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The data break ITU-T T.81 where the decoder reads them, or end
    /// before a sample can be given -- and, where damage is refused, end
    /// before the last scan.
    #[error("the data are no JPEG the decoder reads")]
    Broken(#[source] Malformed),
    /// The frame's components are bands of no colour model, asked for a
    /// screen.
    #[error("a frame of {0} components of no colour model has no picture for a screen")]
    Components(u8),
    /// The frame's size is not known before its scan: a height a DNL
    /// marker states only after it (T.81 B.2.5), whose working set cannot
    /// be reckoned before it is decoded.
    #[error("the frame states no size before its scan")]
    Unsized,
    /// The budget refused the decode's bytes, or its work, or the request
    /// it was for went stale.
    #[error("the decode stopped")]
    Stopped(#[from] Stop),
}

impl From<Exhausted> for Error {
    fn from(exhausted: Exhausted) -> Self {
        Self::Stopped(Stop::Exhausted(exhausted))
    }
}

/// What the decoder found broken, in its own words.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct Malformed(pub(crate) zune_jpeg::errors::DecodeErrors);
