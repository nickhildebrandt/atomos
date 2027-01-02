// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31: the message is
// read through the 32-bit library, the one linked; a code it does not know
// said by its number.
//! Follows `rust-pcre2`: `src/error.rs`; the message read through the 32-bit
//! library, the one linked, and a code the library does not know said by its
//! number rather than a panic; the deprecated `description` and the
//! `#[non_exhaustive]` mark cut; the kind returned by value; its names
//! atomos's.

use std::fmt;

use libc::c_int;

use crate::sys::pcre2_get_error_message_32;

/// A PCRE2 error.
///
/// An error can occur during compilation or during matching. The kind of this
/// error indicates the type of operation being performed when the error
/// occurred.
#[derive(Clone)]
pub struct Error {
    kind: ErrorKind,
    code: c_int,
    offset: Option<usize>,
}

/// The kind of an error indicates the type of operation that was attempted
/// that resulted in an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// An error occurred during compilation of a regex.
    Compile,
    /// An error occurred during JIT compilation of a regex.
    Jit,
    /// An error occurred while matching.
    Match,
    /// An error occurred while querying a compiled regex for info.
    Info,
    /// An error occurred while setting an option.
    Option,
}

impl Error {
    /// Create a new compilation error.
    pub(crate) fn compile(code: c_int, offset: usize) -> Error {
        Error {
            kind: ErrorKind::Compile,
            code,
            offset: Some(offset),
        }
    }

    /// Create a new JIT compilation error.
    pub(crate) fn jit(code: c_int) -> Error {
        Error {
            kind: ErrorKind::Jit,
            code,
            offset: None,
        }
    }

    /// Create a new matching error.
    pub(crate) fn matching(code: c_int) -> Error {
        Error {
            kind: ErrorKind::Match,
            code,
            offset: None,
        }
    }

    /// Create a new info error.
    pub(crate) fn info(code: c_int) -> Error {
        Error {
            kind: ErrorKind::Info,
            code,
            offset: None,
        }
    }

    /// Create a new option error.
    pub(crate) fn option(code: c_int) -> Error {
        Error {
            kind: ErrorKind::Option,
            code,
            offset: None,
        }
    }

    /// Return the kind of this error.
    ///
    /// The kind indicates the type of operation that was attempted which
    /// resulted in this error.
    #[must_use]
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// Return the raw underlying PCRE2 error code.
    ///
    /// This can be useful if one needs to determine exactly which error
    /// occurred, which can be done with case analysis over the library's
    /// `PCRE2_ERROR_*` constants (pcre2api(3), "Error returns from
    /// `pcre2_match()`").
    #[must_use]
    pub fn code(&self) -> c_int {
        self.code
    }

    /// Return the underlying offset associated with this error, if one exists.
    ///
    /// The offset is typically only available for compile time errors, and
    /// is supposed to indicate the general position in the pattern where an
    /// error occurred.
    #[must_use]
    pub fn offset(&self) -> Option<usize> {
        self.offset
    }

    /// Returns the error message from PCRE2.
    ///
    /// Every error of this crate holds a code of the library's list: one the
    /// library returned, or, for a substitution's output that names no
    /// character, `PCRE2_ERROR_UTF32_ERR1` or `PCRE2_ERROR_UTF32_ERR2`, which
    /// the crate sets itself. A code the library does not know is said by its
    /// number.
    #[must_use]
    pub fn error_message(&self) -> String {
        // PCRE2 docs say a buffer size of 120 code units is enough, but we're
        // cautious and double it.
        let mut units = [0u32; 240];
        let length =
            unsafe { pcre2_get_error_message_32(self.code, units.as_mut_ptr(), units.len()) };
        message_of(self.code, length, &units)
    }
}

/// The text `pcre2_get_error_message` wrote into `units` for `code`, given
/// what it returned: the message's length in code units, or a negative error
/// code (`PCRE2_ERROR_BADDATA` for a code it does not know,
/// `PCRE2_ERROR_NOMEMORY` for a message `units` could not hold whole).
fn message_of(code: c_int, length: c_int, units: &[u32]) -> String {
    usize::try_from(length)
        .ok()
        .and_then(|length| units.get(..length))
        .map_or_else(
            || format!("PCRE2 error code {code}"),
            |message| {
                message
                    .iter()
                    .map(|&unit| char::from_u32(unit).unwrap_or(char::REPLACEMENT_CHARACTER))
                    .collect()
            },
        )
}

impl std::error::Error for Error {}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = self.error_message();
        match self.kind {
            ErrorKind::Compile => match self.offset {
                None => write!(f, "PCRE2: error compiling pattern: {message}"),
                Some(offset) => write!(
                    f,
                    "PCRE2: error compiling pattern at offset {offset}: {message}"
                ),
            },
            ErrorKind::Jit => write!(f, "PCRE2: error JIT compiling pattern: {message}"),
            ErrorKind::Match => write!(f, "PCRE2: error matching: {message}"),
            ErrorKind::Info => write!(f, "PCRE2: error getting info: {message}"),
            ErrorKind::Option => write!(f, "PCRE2: error setting option: {message}"),
        }
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // We include the error message in the debug representation since
        // most humans probably don't have PCRE2 error codes memorized.
        f.debug_struct("Error")
            .field("kind", &self.kind)
            .field("code", &self.code)
            .field("offset", &self.offset)
            .field("message", &self.error_message())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, ErrorKind, message_of};
    use crate::sys::{
        PCRE2_ERROR_BADDATA, PCRE2_ERROR_BADOPTION, PCRE2_ERROR_JIT_STACKLIMIT,
        PCRE2_ERROR_MATCHLIMIT, PCRE2_ERROR_NOMATCH, PCRE2_ERROR_NOMEMORY,
    };

    // Technique: example; oracle: PCRE2's own text for PCRE2_ERROR_MATCHLIMIT
    // ("match limit exceeded", the message list of its `pcre2_error.c`).
    #[test]
    fn a_code_the_library_knows_is_said_in_its_own_words() {
        let error = Error::matching(PCRE2_ERROR_MATCHLIMIT);
        assert_eq!(error.error_message(), "match limit exceeded");
        assert_eq!(error.kind(), ErrorKind::Match);
        assert_eq!(error.code(), PCRE2_ERROR_MATCHLIMIT);
        assert_eq!(error.offset(), None);
        assert_eq!(
            error.to_string(),
            "PCRE2: error matching: match limit exceeded"
        );
    }

    // Technique: example; oracle: pcre2api(3), "Obtaining a textual error
    // message": a code the library does not know returns PCRE2_ERROR_BADDATA.
    #[test]
    fn a_code_the_library_does_not_know_is_said_by_its_number() {
        let error = Error::info(1_000_000);
        assert_eq!(error.error_message(), "PCRE2 error code 1000000");
        assert_eq!(
            message_of(-5, PCRE2_ERROR_BADDATA, &[]),
            "PCRE2 error code -5"
        );
    }

    // Technique: example; oracle: pcre2api(3), "Obtaining a textual error
    // message": a message longer than the buffer returns PCRE2_ERROR_NOMEMORY.
    #[test]
    fn a_message_the_buffer_could_not_hold_is_said_by_its_code() {
        assert_eq!(
            message_of(PCRE2_ERROR_NOMATCH, PCRE2_ERROR_NOMEMORY, &[0x6e]),
            format!("PCRE2 error code {PCRE2_ERROR_NOMATCH}")
        );
        assert_eq!(
            message_of(PCRE2_ERROR_NOMATCH, 2, &[0x6e]),
            "PCRE2 error code -1"
        );
    }

    // Technique: example; oracle: Unicode's definition of a scalar value
    // (a surrogate is none), which `char` holds.
    #[test]
    fn a_unit_that_is_no_character_is_said_as_the_replacement_character() {
        assert_eq!(message_of(0, 2, &[0x6f, 0xd800]), "o\u{fffd}");
    }

    // Technique: example; oracle: the crate's Display, one sentence per kind.
    #[test]
    fn each_kind_of_error_names_the_operation_that_failed() {
        let said = [
            // 101: PCRE2's compile error "\\ at end of pattern" (pcre2_error.c).
            (
                Error::compile(101, 3),
                "PCRE2: error compiling pattern at offset 3: ",
            ),
            (
                Error::jit(PCRE2_ERROR_JIT_STACKLIMIT),
                "PCRE2: error JIT compiling pattern: ",
            ),
            (
                Error::info(PCRE2_ERROR_BADOPTION),
                "PCRE2: error getting info: ",
            ),
            (
                Error::option(PCRE2_ERROR_BADOPTION),
                "PCRE2: error setting option: ",
            ),
        ];
        for (error, start) in said {
            let text = error.to_string();
            assert!(text.starts_with(start), "{text:?} starts with {start:?}");
            assert!(
                text.len() > start.len(),
                "{text:?} carries the library's message"
            );
            assert!(format!("{error:?}").contains("message"));
        }
        assert_eq!(Error::compile(101, 3).offset(), Some(3));
        assert_eq!(
            Error::jit(PCRE2_ERROR_JIT_STACKLIMIT).kind(),
            ErrorKind::Jit
        );
    }
}
