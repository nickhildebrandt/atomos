// SPDX-License-Identifier: Apache-2.0

//! Why a value is no part of an index, and why bytes are no index.

/// Bytes that are no index: the rule broken, and the byte it was found at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{fault} at byte {at}")]
pub struct Error {
    /// Where: the byte the broken rule was found at, or the first byte of
    /// the face, the chain or the group that breaks it.
    pub at: usize,
    /// What.
    pub fault: Fault,
}

impl Error {
    /// `fault`, found at `at`.
    #[must_use]
    pub const fn new(at: usize, fault: Fault) -> Self {
        Self { at, fault }
    }
}

/// A rule of the index broken: by a value made, or by bytes read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Fault {
    /// Bytes that do not begin as an index does.
    #[error("no font index: its first bytes are not \"atomosFI\"")]
    NotIndex,
    /// An index of another version of the form, which is refused, never
    /// translated (decision 0082).
    #[error(
        "a font index of version {0}, where this reader reads version {version}",
        version = crate::VERSION
    )]
    Version(u64),
    /// Bytes that end inside a value.
    #[error("a font index cut short")]
    CutShort,
    /// A number written in more bytes than it takes.
    #[error("a number written longer than it is")]
    Overlong,
    /// A number past what its field holds.
    #[error("a number past its field")]
    Overflow,
    /// More of something than its bound.
    #[error("more than {most} {what}")]
    TooMany {
        /// What: faces, chains, names, axes, families or ranges.
        what: &'static str,
        /// The bound.
        most: usize,
    },
    /// A text longer than [`crate::LONGEST_TEXT`].
    #[error("a text longer than {} bytes", crate::LONGEST_TEXT)]
    TooLong,
    /// A text that is no UTF-8.
    #[error("a text that is no UTF-8")]
    NotText,
    /// A byte that names no slant, no generic family or neither of a
    /// flag's two values.
    #[error("byte {0}, which names nothing there")]
    UnknownByte(u8),
    /// A script that is no ISO 15924 code.
    #[error("a script that is no capital and three small letters")]
    Script,
    /// A language that is no BCP 47 tag in small letters.
    #[error("a language that is no tag of small letters and digits")]
    Language,
    /// A weight outside 1 to 1000.
    #[error("a weight outside 1 to 1000")]
    Weight,
    /// A width outside 50 to 200 per cent.
    #[error("a width outside 50 to 200 per cent")]
    Width,
    /// An axis whose default lies outside its range.
    #[error("an axis whose default lies outside its range")]
    AxisRange,
    /// A face's name given twice, or one that is its family.
    #[error("a face's name given twice")]
    NameTwice,
    /// Faces or chains out of their order, or one given twice.
    #[error("faces or chains out of their order")]
    OutOfOrder,
    /// A chain naming a family no face of the index has.
    #[error("a chain naming a family no face has")]
    NoSuchFamily,
    /// A range of code points past Unicode, or whose last lies before its
    /// first.
    #[error("a range of code points past Unicode")]
    CodePoint,
    /// Ranges of code points that overlap, touch or are out of order.
    #[error("ranges of code points that touch")]
    Touching,
    /// A coverage's group table that says other than its ranges do.
    #[error("a coverage's group table that is not its ranges'")]
    Groups,
    /// Bytes after the index.
    #[error("bytes after the index")]
    TrailingBytes,
}

#[cfg(test)]
mod tests {
    use super::{Error, Fault};

    /// Verifies: REQ-FONTINDEX-5. Technique: partition. Oracle:
    /// specification.
    #[test]
    fn every_refusal_says_its_rule_and_a_reading_s_its_byte() {
        let said = [
            (
                Fault::NotIndex,
                "no font index: its first bytes are not \"atomosFI\"",
            ),
            (
                Fault::Version(2),
                "a font index of version 2, where this reader reads version 1",
            ),
            (Fault::CutShort, "a font index cut short"),
            (Fault::Overlong, "a number written longer than it is"),
            (Fault::Overflow, "a number past its field"),
            (
                Fault::TooMany {
                    what: "faces",
                    most: 65_536,
                },
                "more than 65536 faces",
            ),
            (Fault::TooLong, "a text longer than 4096 bytes"),
            (Fault::NotText, "a text that is no UTF-8"),
            (Fault::UnknownByte(7), "byte 7, which names nothing there"),
            (
                Fault::Script,
                "a script that is no capital and three small letters",
            ),
            (
                Fault::Language,
                "a language that is no tag of small letters and digits",
            ),
            (Fault::Weight, "a weight outside 1 to 1000"),
            (Fault::Width, "a width outside 50 to 200 per cent"),
            (
                Fault::AxisRange,
                "an axis whose default lies outside its range",
            ),
            (Fault::NameTwice, "a face's name given twice"),
            (Fault::OutOfOrder, "faces or chains out of their order"),
            (Fault::NoSuchFamily, "a chain naming a family no face has"),
            (Fault::CodePoint, "a range of code points past Unicode"),
            (Fault::Touching, "ranges of code points that touch"),
            (
                Fault::Groups,
                "a coverage's group table that is not its ranges'",
            ),
            (Fault::TrailingBytes, "bytes after the index"),
        ];
        for (fault, text) in said {
            assert_eq!(fault.to_string(), text);
        }
        assert_eq!(
            Error::new(9, Fault::CutShort).to_string(),
            "a font index cut short at byte 9"
        );
    }
}
