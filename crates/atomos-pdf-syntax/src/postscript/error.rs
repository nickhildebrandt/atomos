// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-postscript`: `hayro-postscript/src/error.rs`; the variants by
//! cause, each with the byte offset of the token it refuses, and the budget's
//! stop are atomos's own.
//!
//! Why the lexer refused a token.
//!
//! The PostScript Language Reference (third edition) knows two errors of
//! its scanner: `syntaxerror` (section 3.2), for a token that is not
//! well formed, and `limitcheck` (Appendix B), for a number beyond the
//! implementation's limits. The lexer divides the first by its cause --
//! an unmatched closing delimiter, an input that ends inside a token, a
//! character a string's encoding does not allow -- and adds the bound on
//! the nesting of procedures that it sets itself
//! ([`NESTING`](crate::postscript::NESTING)), and the stop of its budget's
//! work. Each error names the byte offset, in the input the
//! [`Lexer`](crate::postscript::Lexer) was given, at which the refused
//! token begins.

use atomos_budget::Stop;

atomos_error::error! {
    /// Why the lexer refused a token.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// A `)`, `>` or `}` that closes nothing (a `syntaxerror` in section
        /// 3.2 of the PostScript Language Reference).
        #[error("the PostScript input at byte {offset} closes a string or procedure it never opened")]
        Unexpected {
            /// The offset of the closing delimiter.
            offset: usize,
        },
        /// A string or a procedure that the input ends inside of.
        #[error(
            "the PostScript string or procedure at byte {offset} is not closed before the input ends"
        )]
        Unterminated {
            /// The offset of the string's or procedure's opening delimiter.
            offset: usize,
        },
        /// A hexadecimal or ASCII base-85 string with a character or a group
        /// its encoding does not allow (section 3.2.4).
        #[error(
            "the PostScript string at byte {offset} holds a character or group its encoding does not allow"
        )]
        Malformed {
            /// The offset of the string's opening delimiter.
            offset: usize,
        },
        /// A radix number past 32 bits, or a real past the range of a
        /// double-precision number (a `limitcheck`, Appendix B).
        #[error("the PostScript number at byte {offset} is beyond the range of its kind")]
        Range {
            /// The offset of the number's first character.
            offset: usize,
        },
        /// A procedure nested deeper than
        /// [`NESTING`](crate::postscript::NESTING) levels.
        #[error("the PostScript procedure at byte {offset} is nested deeper than the lexer allows")]
        Nesting {
            /// The offset of the opening brace one level too deep.
            offset: usize,
        },
        /// The budget stopped the reading: its work is spent, or the request
        /// it was for is stale.
        #[error("the PostScript input was stopped at byte {offset}: {stop}")]
        Stopped {
            /// The offset of the token whose reading spent the work.
            offset: usize,
            /// Why the budget stopped it.
            stop: Stop,
        },
    }
}
