// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! What reading a number's text can fail with.

atomos_error::error! {
    /// A text that is no number of the form asked.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// The text is no integer of the radix: an optional sign and at least
        /// one digit of the radix, nothing else.
        #[error("the text is no integer of radix {radix}")]
        Integer {
            /// The radix asked.
            radix: u32,
        },
        /// The text is no fraction: an integer, a `/` and a positive integer
        /// below it, in decimal, or an integer alone.
        #[error("the text is no fraction of decimal integers with a denominator other than zero")]
        Rational,
        /// The text is no hexadecimal float as [`crate::Float::to_hexadecimal`]
        /// writes one.
        #[error("the text is no hexadecimal float")]
        Float,
        /// The text names a finite float other than zero beyond MPFR's
        /// exponent range, which would read as an infinity or as zero.
        #[error("the text names a float beyond the exponent range")]
        FloatRange,
    }
}
