// SPDX-License-Identifier: Apache-2.0
//
// From hayro-postscript's `name` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the readers that cannot fail are atomos's own.

//! Names (PostScript Language Reference, third edition, section 3.2.5).
//!
//! ```text
//! literal    = "/" regular*
//! immediate  = "//" regular*          (section 3.12.2)
//! executable = regular+               (when it is no number, section 3.2.3)
//! ```
//!
//! A name is any run of regular characters (section 3.2.1); a literal
//! name is preceded by `/`, an immediately evaluated name by `//`, and
//! both may be empty. Unlike a PDF name (ISO 32000-2 section 7.3.5), a
//! PostScript name knows no `#` escape: `/lime#20Green` is the name of
//! twelve bytes it is written with. The lexer gives the delimiters `[`,
//! `]`, `<<` and `>>` as the executable names they are (sections 3.2.6
//! and 3.2.8), so that the caller builds its own arrays and dictionaries.

use crate::postscript::reader::{ProgramReader, is_regular};

/// A PostScript name: its bytes, and whether it is literal, immediately
/// evaluated or executable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Name<'a> {
    bytes: &'a [u8],
    kind: Kind,
}

impl<'a> Name<'a> {
    /// Whether the name was written with one `/`: a literal name.
    #[must_use]
    pub fn is_literal(&self) -> bool {
        self.kind == Kind::Literal
    }

    /// Whether the name was written with `//`: an immediately evaluated
    /// name (section 3.12.2).
    #[must_use]
    pub fn is_immediate(&self) -> bool {
        self.kind == Kind::Immediate
    }

    /// The name's bytes, without its slashes.
    #[must_use]
    pub fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// An executable name of `bytes`.
    pub(crate) fn executable(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            kind: Kind::Executable,
        }
    }
}

/// How a name was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Without a slash.
    Executable,
    /// With one slash.
    Literal,
    /// With two slashes.
    Immediate,
}

/// Reads a literal or immediately evaluated name; `reader` is at its
/// first slash.
pub(crate) fn read_slashed<'a>(reader: &mut ProgramReader<'a>) -> Name<'a> {
    reader.skip(1);
    let kind = if reader.starts_with(b"/") {
        reader.skip(1);
        Kind::Immediate
    } else {
        Kind::Literal
    };
    let bytes = read_regular(reader);
    Name { bytes, kind }
}

/// Reads the run of regular characters at the offset, which may be empty.
pub(crate) fn read_regular<'a>(reader: &mut ProgramReader<'a>) -> &'a [u8] {
    let start = reader.offset();
    reader.skip_while(is_regular);
    reader.since(start)
}
