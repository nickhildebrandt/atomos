// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Why a JPEG could not be read or decoded.

use atomos_budget::{Exhausted, Stop};
use zune_jpeg::errors::DecodeErrors;

atomos_error::error! {
    /// Why a JPEG could not be read or decoded.
    #[derive(Debug)]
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
}

impl From<Exhausted> for Error {
    fn from(exhausted: Exhausted) -> Self {
        Self::Stopped(Stop::Exhausted(exhausted))
    }
}

atomos_error::error! {
    /// What the decoder found broken, in its own words.
    #[error("{0}")]
    #[derive(Debug)]
    pub struct Malformed(pub(crate) zune_jpeg::errors::DecodeErrors);
}

impl Malformed {
    /// Whether the data end before what the decoder read was whole.
    #[must_use]
    pub fn ends_early(&self) -> bool {
        self.0.is_recoverable_eof()
    }

    /// Whether the data use a coding the decoder does not decode.
    #[must_use]
    pub fn is_unsupported(&self) -> bool {
        matches!(self.0, DecodeErrors::Unsupported(_))
    }
}

#[cfg(test)]
mod tests {
    use zune_jpeg::errors::{DecodeErrors, UnsupportedSchemes};

    use super::Malformed;

    /// Verifies: REQ-FORMAT-258. Technique: partition (each condition the
    /// decoder's errors are sorted into, and one of none). Oracle:
    /// specification (data that end, a coding not decoded, and anything
    /// else broken).
    #[test]
    fn a_decoder_s_error_says_its_one_condition() {
        let conditions = |error| {
            let found = Malformed(error);
            (found.ends_early(), found.is_unsupported())
        };
        assert_eq!(conditions(DecodeErrors::ExhaustedData), (true, false));
        assert_eq!(
            conditions(DecodeErrors::Unsupported(
                UnsupportedSchemes::LosslessHuffman
            )),
            (false, true)
        );
        assert_eq!(
            conditions(DecodeErrors::FormatStatic("broken")),
            (false, false)
        );
    }
}
