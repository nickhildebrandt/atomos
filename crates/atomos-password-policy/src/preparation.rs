// SPDX-License-Identifier: Apache-2.0

//! A password prepared by SASLprep (RFC 4013), the profile of stringprep
//! (RFC 3454) that a protocol or a format names for the passwords it
//! compares as bytes: PDF 2.0's AES-256 security handler prepares its
//! UTF-8 passwords so (ISO 32000-2, Algorithm 2.A), and SCRAM's passwords
//! are (RFC 5802) wherever a client of atomos comes to them. The same
//! password typed on another keyboard then gives the same bytes, and so the
//! same key.
//!
//! The profile's steps, in RFC 3454's order (its section 3), with its
//! tables as RFC 3454 fixes them for Unicode 3.2 (`data/rfc3454/tables.txt`,
//! the RFC's own lines):
//!
//! 1. **Mapping** (RFC 4013 section 2.1): a non-ASCII space (table C.1.2)
//!    becomes U+0020, and a character commonly mapped to nothing (table
//!    B.1) is left out. U+200B is in both tables; it becomes a space, as
//!    the space is mapped first, the order PostgreSQL's and rust-postgres'
//!    preparations take.
//! 2. **Normalisation**: Unicode's Normalization Form KC (UAX #15), by the
//!    workspace's one normaliser's tables (`unicode_normalization::char`'s
//!    decomposition, combining classes and composition), its three steps
//!    run here over secret memory, as the password is. Its tables are
//!    Unicode's current ones,
//!    which normalise every code point assigned in Unicode 3.2 as 3.2 did
//!    but five CJK compatibility ideographs that Corrigendum #4 changed
//!    (U+2F868, U+2F874, U+2F91F, U+2F95F and U+2F9BF): what every
//!    implementation on a current normaliser does.
//! 3. **Prohibition** (RFC 4013 section 2.3): no character of tables C.1.2,
//!    C.2.1, C.2.2, C.3, C.4, C.5, C.6, C.7, C.8 or C.9 is left.
//! 4. **Bidirectional characters** (RFC 3454 section 6, as RFC 4013 section
//!    2.4 asks): a string with a right-to-left character (table D.1) holds
//!    no left-to-right one (table D.2), and begins and ends with a
//!    right-to-left one.
//!
//! A code point Unicode 3.2 left unassigned (table A.1) is refused in a
//! stored string, the password being set, and taken as it is in a query,
//! the password being checked (RFC 3454 section 7): a password set under
//! the profile never holds one, and checking one never refuses what a
//! newer implementation might have stored.
//!
//! What is refused is said by the table and the place, never by the
//! character: it is part of a secret. A password of more than
//! [`INPUT_MOST`] bytes is refused before any of it is prepared.
//!
//! Every character of the password, from its mapping to its UTF-8, lies in
//! `atomos-secret`'s secret memory (decision 0156) and nowhere else: the
//! normalisation's decomposed characters, their reordering and their
//! composition are written in place there, and the prepared UTF-8 beside
//! them, never in a buffer of the normaliser's own.

use std::cmp::Ordering;
use std::fmt;
use std::sync::OnceLock;

use atomos_secret::{Buffer, Bytes};
use unicode_normalization::char::{canonical_combining_class, compose, decompose_compatible};

/// RFC 3454's tables that the profile reads, the RFC's own lines between
/// its "Start Table" and "End Table" markers.
const TABLES: &str = include_str!("../data/rfc3454/tables.txt");

/// The longest password prepared, in bytes of its UTF-8: far beyond any
/// password a person types -- the formats that prepare one read 127
/// bytes of it at most (ISO 32000-2, Algorithm 2.A) -- and short enough
/// that what its preparation lays in secret memory, its decomposition of
/// up to eighteen characters for one, stays far below the memory-lock
/// limit every program of a person shares.
pub const INPUT_MOST: usize = 1024;

/// Which string the profile prepares (RFC 3454 section 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Use {
    /// A password checked against one set before: a code point Unicode
    /// 3.2 left unassigned is taken as it is.
    Query,
    /// A password being set: a code point Unicode 3.2 left unassigned is
    /// refused.
    Stored,
}

/// A table of prohibited characters (RFC 4013 section 2.3), by the name
/// RFC 3454's appendix C gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prohibited {
    /// C.1.2, non-ASCII space characters.
    NonAsciiSpace,
    /// C.2.1, ASCII control characters.
    AsciiControl,
    /// C.2.2, non-ASCII control characters.
    NonAsciiControl,
    /// C.3, private use.
    PrivateUse,
    /// C.4, non-character code points.
    NonCharacter,
    /// C.5, surrogate codes.
    Surrogate,
    /// C.6, inappropriate for plain text.
    NotPlainText,
    /// C.7, inappropriate for canonical representation.
    NotCanonical,
    /// C.8, change display properties or are deprecated.
    DisplayProperty,
    /// C.9, tagging characters.
    Tagging,
}

impl Prohibited {
    /// Every table the profile prohibits, in RFC 4013 section 2.3's order.
    pub const ALL: [Self; 10] = [
        Self::NonAsciiSpace,
        Self::AsciiControl,
        Self::NonAsciiControl,
        Self::PrivateUse,
        Self::NonCharacter,
        Self::Surrogate,
        Self::NotPlainText,
        Self::NotCanonical,
        Self::DisplayProperty,
        Self::Tagging,
    ];

    /// The table's name in RFC 3454's appendix C, as `C.2.1`.
    #[must_use]
    pub fn table(self) -> &'static str {
        match self {
            Self::NonAsciiSpace => "C.1.2",
            Self::AsciiControl => "C.2.1",
            Self::NonAsciiControl => "C.2.2",
            Self::PrivateUse => "C.3",
            Self::NonCharacter => "C.4",
            Self::Surrogate => "C.5",
            Self::NotPlainText => "C.6",
            Self::NotCanonical => "C.7",
            Self::DisplayProperty => "C.8",
            Self::Tagging => "C.9",
        }
    }

    /// What the table holds, in RFC 3454's words.
    fn title(self) -> &'static str {
        match self {
            Self::NonAsciiSpace => "non-ASCII space characters",
            Self::AsciiControl => "ASCII control characters",
            Self::NonAsciiControl => "non-ASCII control characters",
            Self::PrivateUse => "private use",
            Self::NonCharacter => "non-character code points",
            Self::Surrogate => "surrogate codes",
            Self::NotPlainText => "inappropriate for plain text",
            Self::NotCanonical => "inappropriate for canonical representation",
            Self::DisplayProperty => "change display properties or are deprecated",
            Self::Tagging => "tagging characters",
        }
    }
}

/// As RFC 3454 names it: `table C.2.1 (ASCII control characters)`.
impl fmt::Display for Prohibited {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "table {} ({})", self.table(), self.title())
    }
}

atomos_error::error! {
    /// Why a password cannot be prepared: the rule it breaks and the place,
    /// counted in characters from 0, never the character itself.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Refusal {
        /// A stored password holds a code point Unicode 3.2 left unassigned
        /// (table A.1), at this place of the password as given.
        #[error(
            "the character at {at} of the password is unassigned in Unicode 3.2 (RFC 3454 table A.1), which a password being set may not hold"
        )]
        Unassigned {
            /// Its place in the password as given.
            at: usize,
        },
        /// The prepared password holds a prohibited character, at this place
        /// of the prepared password.
        #[error("the character at {at} of the prepared password is prohibited by RFC 3454 {table}")]
        Prohibited {
            /// The table that prohibits it.
            table: Prohibited,
            /// Its place in the prepared password.
            at: usize,
        },
        /// The prepared password holds right-to-left characters and a
        /// left-to-right one, at this place (RFC 3454 section 6, its second
        /// requirement).
        #[error(
            "the prepared password holds right-to-left characters and a left-to-right one at {at} (RFC 3454 section 6)"
        )]
        MixedDirection {
            /// The left-to-right character's place in the prepared password.
            at: usize,
        },
        /// The prepared password holds right-to-left characters but does not
        /// both begin and end with one (RFC 3454 section 6, its third
        /// requirement).
        #[error(
            "the prepared password holds right-to-left characters but does not both begin and end with one (RFC 3454 section 6)"
        )]
        UnenclosedRightToLeft,
        /// The password is longer than [`INPUT_MOST`] bytes of UTF-8.
        #[error("the password is longer than {most} bytes, the most prepared")]
        TooLong {
            /// [`INPUT_MOST`].
            most: usize,
        },
    }
}

/// `input` prepared by SASLprep, as `usage` asks: its UTF-8, the bytes a
/// format or a protocol compares, in the one secret type (decision 0156).
/// The password is mapped and normalised into secret memory, one character
/// to a cell, its characters checked there, and their UTF-8 written in place into
/// secret memory of its whole size, made at once -- a compatibility form can
/// grow many times over --, so that no character of the password ever
/// stands in ordinary memory or is left behind where a buffer that grew was
/// moved.
///
/// # Errors
///
/// [`Refusal`], naming the rule `input` breaks and where;
/// [`Refusal::TooLong`] for more than [`INPUT_MOST`] bytes.
pub fn prepared(input: &str, usage: Use) -> Result<Bytes, Refusal> {
    if input.len() > INPUT_MOST {
        return Err(Refusal::TooLong { most: INPUT_MOST });
    }
    let tables = tables();
    if usage == Use::Stored
        && let Some(at) = input
            .chars()
            .position(|character| contains(&tables.unassigned, character))
    {
        return Err(Refusal::Unassigned { at });
    }
    let normalised = normalised(tables, input);
    let cells = normalised.expose_secret();
    let characters = || (0..cells.len() / CELL).map(|index| cell(cells, index));
    tables.check(characters)?;
    let size = characters().map(char::len_utf8).sum();
    let mut prepared = Buffer::with_capacity(size);
    prepared.resize(size);
    // Each character written after the last, into the room left: the room
    // is the characters' whole length, so that each has its own.
    let mut at = 0;
    for character in characters() {
        let room = prepared
            .expose_secret_mut()
            .get_mut(at..)
            .unwrap_or_default();
        at += character.encode_utf8(room).len();
    }
    Ok(Bytes::from(prepared))
}

/// How many bytes a character takes in [`normalised`]'s secret memory: its
/// scalar value, little-endian.
const CELL: usize = 4;

/// The character in cell `index` of `cells`; U+FFFD where the cell holds
/// none, which no cell [`normalised`] writes does.
fn cell(cells: &[u8], index: usize) -> char {
    let mut value = [0; CELL];
    let read = cells.get(index * CELL..(index + 1) * CELL);
    for (into, from) in value.iter_mut().zip(read.unwrap_or_default()) {
        *into = *from;
    }
    char::from_u32(u32::from_le_bytes(value)).unwrap_or(char::REPLACEMENT_CHARACTER)
}

/// `character` written into cell `index` of `cells`.
fn write_cell(cells: &mut [u8], index: usize, character: char) {
    let written = cells.get_mut(index * CELL..(index + 1) * CELL);
    for (into, from) in written
        .unwrap_or_default()
        .iter_mut()
        .zip(u32::from(character).to_le_bytes())
    {
        *into = from;
    }
}

/// `input` mapped (RFC 4013 section 2.1) and normalised to Form KC (UAX
/// #15, section 3.11 and Unicode's chapter 3.11), one character a cell, in
/// secret memory made at once at the length of its decomposition: the
/// three steps of the form run there in place -- the full compatibility
/// decomposition written in, the canonical ordering of each run of
/// non-starters, and the canonical composition, each character composed
/// with the last starter where nothing between them blocks it -- by the
/// normaliser's tables, so that no character is ever kept by the
/// normaliser itself. The cells past the composed characters are wiped.
fn normalised(tables: &Tables, input: &str) -> Buffer {
    let mut count = 0;
    for character in tables.mapped(input) {
        decompose_compatible(character, |_| count += 1);
    }
    let mut normalised = Buffer::with_capacity(count * CELL);
    normalised.resize(count * CELL);
    let cells = normalised.expose_secret_mut();
    let mut written = 0;
    for character in tables.mapped(input) {
        decompose_compatible(character, |decomposed| {
            write_cell(cells, written, decomposed);
            written += 1;
        });
    }
    // The canonical ordering: each non-starter moved back past those of a
    // higher combining class, never past a starter; stable.
    for index in 1..count {
        let character = cell(cells, index);
        let class = canonical_combining_class(character);
        if class == 0 {
            continue;
        }
        let mut place = index;
        while place > 0 {
            let before = cell(cells, place - 1);
            let before_class = canonical_combining_class(before);
            if before_class == 0 || before_class <= class {
                break;
            }
            write_cell(cells, place, before);
            place -= 1;
        }
        write_cell(cells, place, character);
    }
    // The canonical composition, in place: what is written never passes
    // what is read.
    let mut composed = 0;
    let mut starter: Option<usize> = None;
    let mut last_class: Option<u8> = None;
    for index in 0..count {
        let character = cell(cells, index);
        let class = canonical_combining_class(character);
        if let Some(at) = starter
            && last_class.is_none_or(|last| last < class)
            && let Some(both) = compose(cell(cells, at), character)
        {
            write_cell(cells, at, both);
            continue;
        }
        if class == 0 {
            starter = Some(composed);
            last_class = None;
        } else if starter.is_some() {
            last_class = Some(class);
        }
        write_cell(cells, composed, character);
        composed += 1;
    }
    normalised.truncate(composed * CELL);
    normalised
}

/// A range of code points, its first and its last.
type Range = (u32, u32);

/// The tables the profile reads, each sorted by its ranges.
#[derive(Debug)]
struct Tables {
    /// A.1, unassigned code points in Unicode 3.2.
    unassigned: Vec<Range>,
    /// B.1, commonly mapped to nothing.
    nothing: Vec<Range>,
    /// C.1.2 to C.9, in [`Prohibited::ALL`]'s order.
    prohibited: Vec<(Prohibited, Vec<Range>)>,
    /// D.1, characters with bidirectional property "R" or "AL".
    right_to_left: Vec<Range>,
    /// D.2, characters with bidirectional property "L".
    left_to_right: Vec<Range>,
}

/// The tables, read once from [`TABLES`].
fn tables() -> &'static Tables {
    static READ: OnceLock<Tables> = OnceLock::new();
    READ.get_or_init(|| Tables::read(TABLES))
}

impl Tables {
    /// The tables `text` holds, each between its RFC's "Start Table" and
    /// "End Table" lines; a table it does not hold is empty.
    fn read(text: &str) -> Self {
        let mut sections = Vec::new();
        let mut current: Option<(&str, Vec<Range>)> = None;
        for line in text.lines().map(str::trim) {
            if line.starts_with('#') {
                continue;
            }
            if let Some(rest) = line.strip_prefix("----- Start Table ") {
                let name = rest.split(' ').next().unwrap_or_default();
                current = Some((name, Vec::new()));
            } else if line.starts_with("----- End Table ") {
                sections.extend(current.take());
            } else if let Some((_, ranges)) = current.as_mut()
                && let Some(range) = range(line)
            {
                ranges.push(range);
            }
        }
        let mut take = |name: &str| {
            let mut ranges = sections
                .iter_mut()
                .find(|(section, _)| *section == name)
                .map_or_else(Vec::new, |(_, ranges)| std::mem::take(ranges));
            ranges.sort_unstable();
            ranges
        };
        Self {
            unassigned: take("A.1"),
            nothing: take("B.1"),
            prohibited: Prohibited::ALL
                .into_iter()
                .map(|table| (table, take(table.table())))
                .collect(),
            right_to_left: take("D.1"),
            left_to_right: take("D.2"),
        }
    }

    /// `input` mapped (RFC 4013 section 2.1): a non-ASCII space becomes
    /// U+0020, and a character commonly mapped to nothing is left out.
    fn mapped<'a>(&'a self, input: &'a str) -> impl Iterator<Item = char> + 'a {
        input.chars().filter_map(|character| {
            if self.is_prohibited(Prohibited::NonAsciiSpace, character) {
                Some(' ')
            } else if contains(&self.nothing, character) {
                None
            } else {
                Some(character)
            }
        })
    }

    /// Whether `table` holds `character`.
    fn is_prohibited(&self, table: Prohibited, character: char) -> bool {
        self.prohibited
            .iter()
            .find(|(prohibited, _)| *prohibited == table)
            .is_some_and(|(_, ranges)| contains(ranges, character))
    }

    /// Whether the prepared password, whose characters each call of
    /// `prepared` gives afresh, holds no prohibited character and keeps the
    /// bidirectional rule (RFC 4013 sections 2.3 and 2.4).
    fn check<I: Iterator<Item = char>>(&self, prepared: impl Fn() -> I) -> Result<(), Refusal> {
        for (at, character) in prepared().enumerate() {
            if let Some((table, _)) = self
                .prohibited
                .iter()
                .find(|(_, ranges)| contains(ranges, character))
            {
                return Err(Refusal::Prohibited { table: *table, at });
            }
        }
        let right_to_left = |character| contains(&self.right_to_left, character);
        if !prepared().any(right_to_left) {
            return Ok(());
        }
        if let Some(at) = prepared().position(|character| contains(&self.left_to_right, character))
        {
            return Err(Refusal::MixedDirection { at });
        }
        let first = prepared().next().is_some_and(right_to_left);
        let last = prepared().last().is_some_and(right_to_left);
        if first && last {
            Ok(())
        } else {
            Err(Refusal::UnenclosedRightToLeft)
        }
    }
}

/// The range a table's line names, as RFC 3454 writes it: `0221`,
/// `0234-024F`, and whatever follows a `;` (a mapping, a name) left
/// aside; none for a line that names none.
fn range(line: &str) -> Option<Range> {
    let code = line.split(';').next()?.trim();
    let (first, last) = code.split_once('-').unwrap_or((code, code));
    Some((
        u32::from_str_radix(first, 16).ok()?,
        u32::from_str_radix(last, 16).ok()?,
    ))
}

/// Whether one of the sorted `ranges` holds `character`.
fn contains(ranges: &[Range], character: char) -> bool {
    let code = u32::from(character);
    ranges
        .binary_search_by(|&(first, last)| {
            if last < code {
                Ordering::Less
            } else if first > code {
                Ordering::Greater
            } else {
                Ordering::Equal
            }
        })
        .is_ok()
}

#[cfg(test)]
mod tests {
    use atomos_secret::Bytes;
    use proptest::prelude::*;
    use unicode_normalization::{UnicodeNormalization as _, is_nfkc};

    use super::{INPUT_MOST, Prohibited, Range, Refusal, Use, contains, prepared, tables};

    /// The preparation's type, held at compile time: what it hands out is
    /// `atomos-secret`'s bytes. With a plain `String` or `Vec<u8>` in its
    /// place this line does not compile; its running twin is every test
    /// here, which reads the result through `expose_secret` alone.
    const PREPARATION: fn(&str, Use) -> Result<Bytes, Refusal> = prepared;

    /// The prepared bytes, as text: UTF-8, or the test fails.
    fn text(secret: &Bytes) -> String {
        String::from_utf8(secret.expose_secret().to_vec()).expect("UTF-8")
    }

    /// The password `input` prepared as a query, as text.
    fn query(input: &str) -> Result<String, Refusal> {
        PREPARATION(input, Use::Query).map(|secret| text(&secret))
    }

    /// The character of code point `code`.
    fn character(code: u32) -> char {
        char::from_u32(code).expect("a scalar value")
    }

    /// Verifies: REQ-PDF-219. Technique: example-based, RFC 4013
    /// section 3's table. Oracle: the RFC's own expected outputs.
    #[test]
    fn rfc_4013_s_examples_are_prepared_as_it_writes_them() {
        // SOFT HYPHEN mapped to nothing.
        assert_eq!(query("I\u{AD}X").expect("prepared"), "IX");
        // No transformation.
        assert_eq!(query("user").expect("prepared"), "user");
        // Case preserved, will not match #2.
        assert_eq!(query("USER").expect("prepared"), "USER");
        // Output is NFKC, input in ISO 8859-1.
        assert_eq!(query("\u{AA}").expect("prepared"), "a");
        // Output is NFKC, will match #1.
        assert_eq!(query("\u{2168}").expect("prepared"), "IX");
        // Error: prohibited character.
        assert_eq!(
            query("\u{7}"),
            Err(Refusal::Prohibited {
                table: Prohibited::AsciiControl,
                at: 0
            })
        );
        // Error: bidirectional check.
        assert_eq!(query("\u{627}\u{31}"), Err(Refusal::UnenclosedRightToLeft));
    }

    /// Verifies: REQ-PDF-219. Technique: exhaustive, every prohibited
    /// table. Oracle: RFC 3454 appendix C's headings, as the RFC writes
    /// each table's number and title.
    #[test]
    fn each_prohibited_table_is_said_by_the_rfc_s_number_and_title() {
        let said: Vec<String> = Prohibited::ALL.iter().map(ToString::to_string).collect();
        assert_eq!(
            said,
            [
                "table C.1.2 (non-ASCII space characters)",
                "table C.2.1 (ASCII control characters)",
                "table C.2.2 (non-ASCII control characters)",
                "table C.3 (private use)",
                "table C.4 (non-character code points)",
                "table C.5 (surrogate codes)",
                "table C.6 (inappropriate for plain text)",
                "table C.7 (inappropriate for canonical representation)",
                "table C.8 (change display properties or are deprecated)",
                "table C.9 (tagging characters)",
            ]
        );
    }

    /// Verifies: REQ-PDF-219. Technique: boundary values, the first
    /// and the last entry of each table as RFC 3454 lists it. Oracle: the
    /// RFC's appendix.
    #[test]
    fn each_table_holds_its_first_and_its_last_entry_as_the_rfc_lists_them() {
        let tables = tables();
        let expected: [(&str, &[Range], usize, Range, Range); 4] = [
            (
                "A.1",
                &tables.unassigned,
                396,
                (0x221, 0x221),
                (0xE0080, 0xEFFFD),
            ),
            ("B.1", &tables.nothing, 27, (0xAD, 0xAD), (0xFEFF, 0xFEFF)),
            (
                "D.1",
                &tables.right_to_left,
                34,
                (0x5BE, 0x5BE),
                (0xFE76, 0xFEFC),
            ),
            (
                "D.2",
                &tables.left_to_right,
                360,
                (0x41, 0x5A),
                (0x10_0000, 0x10_FFFD),
            ),
        ];
        for (name, ranges, count, first, last) in expected {
            assert_eq!(ranges.len(), count, "{name}");
            assert_eq!(ranges.first(), Some(&first), "{name}");
            assert_eq!(ranges.last(), Some(&last), "{name}");
        }
        let prohibited: [(Prohibited, usize, Range, Range); 10] = [
            (
                Prohibited::NonAsciiSpace,
                17,
                (0xA0, 0xA0),
                (0x3000, 0x3000),
            ),
            (Prohibited::AsciiControl, 2, (0, 0x1F), (0x7F, 0x7F)),
            (
                Prohibited::NonAsciiControl,
                16,
                (0x80, 0x9F),
                (0x1D173, 0x1D17A),
            ),
            (
                Prohibited::PrivateUse,
                3,
                (0xE000, 0xF8FF),
                (0x10_0000, 0x10_FFFD),
            ),
            (
                Prohibited::NonCharacter,
                18,
                (0xFDD0, 0xFDEF),
                (0x10_FFFE, 0x10_FFFF),
            ),
            (Prohibited::Surrogate, 1, (0xD800, 0xDFFF), (0xD800, 0xDFFF)),
            (
                Prohibited::NotPlainText,
                5,
                (0xFFF9, 0xFFF9),
                (0xFFFD, 0xFFFD),
            ),
            (
                Prohibited::NotCanonical,
                1,
                (0x2FF0, 0x2FFB),
                (0x2FF0, 0x2FFB),
            ),
            (
                Prohibited::DisplayProperty,
                15,
                (0x340, 0x340),
                (0x206F, 0x206F),
            ),
            (
                Prohibited::Tagging,
                2,
                (0xE0001, 0xE0001),
                (0xE0020, 0xE007F),
            ),
        ];
        assert_eq!(tables.prohibited.len(), Prohibited::ALL.len());
        for ((table, ranges), (expected, count, first, last)) in
            tables.prohibited.iter().zip(prohibited)
        {
            assert_eq!(*table, expected);
            assert_eq!(ranges.len(), count, "{table}");
            assert_eq!(ranges.first(), Some(&first), "{table}");
            assert_eq!(ranges.last(), Some(&last), "{table}");
        }
    }

    /// Verifies: REQ-PDF-219. Technique: equivalence partitioning,
    /// one character of each prohibited table that the mapping and the
    /// normalisation leave as it is. Oracle: RFC 4013 section 2.3 (each is
    /// refused, named by its table and its place).
    #[test]
    fn a_character_of_each_prohibited_table_is_refused_by_its_table_and_place() {
        let tables = tables();
        for (table, code) in [
            (Prohibited::AsciiControl, 0x7F),
            (Prohibited::NonAsciiControl, 0x6DD),
            (Prohibited::PrivateUse, 0xE000),
            (Prohibited::NonCharacter, 0xFFFE),
            (Prohibited::NotPlainText, 0xFFFD),
            (Prohibited::NotCanonical, 0x2FF0),
            (Prohibited::DisplayProperty, 0x200E),
            (Prohibited::Tagging, 0xE0001),
        ] {
            assert!(tables.is_prohibited(table, character(code)), "{table}");
            let input = format!("ab{}", character(code));
            assert_eq!(
                query(&input),
                Err(Refusal::Prohibited { table, at: 2 }),
                "{table}"
            );
        }
        // A surrogate is no character of Rust's: the table is read, and
        // its one range is the surrogates' whole.
        assert!(
            (0xD800..=0xDFFF).all(|code| char::from_u32(code).is_none()),
            "every code of table C.5 is a surrogate"
        );
        assert_eq!(
            Refusal::Prohibited {
                table: Prohibited::AsciiControl,
                at: 3
            }
            .to_string(),
            "the character at 3 of the prepared password is prohibited by RFC 3454 table C.2.1 (ASCII control characters)"
        );
    }

    /// Verifies: REQ-PDF-219. Technique: equivalence partitioning of
    /// the mapping (RFC 4013 section 2.1). Oracle: the RFC's two mappings.
    #[test]
    fn non_ascii_spaces_become_a_space_and_what_maps_to_nothing_is_left_out() {
        assert_eq!(query("a\u{A0}b\u{3000}c").expect("prepared"), "a b c");
        assert_eq!(query("a\u{200B}b").expect("prepared"), "a b");
        assert_eq!(query("\u{FEFF}a\u{FE0F}b\u{34F}").expect("prepared"), "ab");
        // A non-ASCII space is never left in a prepared password: table
        // C.1.2's prohibition holds of the mapped string by construction.
        assert_eq!(query("\u{2000}").expect("prepared"), " ");
    }

    /// Verifies: REQ-PDF-219. Technique: equivalence partitioning of
    /// RFC 3454 section 6's three cases. Oracle: the section's rules.
    #[test]
    fn right_to_left_text_is_prepared_only_where_the_bidirectional_rule_holds() {
        // Right-to-left alone, beginning and ending with such characters:
        // a digit between them is neither left-to-right nor right-to-left.
        assert_eq!(
            query("\u{5D0}1\u{5D1}").expect("prepared"),
            "\u{5D0}1\u{5D1}"
        );
        // A left-to-right letter beside right-to-left ones.
        assert_eq!(
            query("\u{5D0}a\u{5D1}"),
            Err(Refusal::MixedDirection { at: 1 })
        );
        // Right-to-left, beginning with another character.
        assert_eq!(query("1\u{5D0}"), Err(Refusal::UnenclosedRightToLeft));
        // Left-to-right text and neutral characters alone need nothing.
        assert_eq!(query("abc 123").expect("prepared"), "abc 123");
    }

    /// Verifies: REQ-PDF-219. Technique: equivalence partitioning of
    /// RFC 3454 section 7's two uses. Oracle: the section: a stored string
    /// holds no unassigned code point, a query may.
    #[test]
    fn an_unassigned_code_point_is_refused_when_set_and_taken_when_checked() {
        // U+0221 was unassigned in Unicode 3.2 (table A.1's first entry).
        let input = "ab\u{221}";
        assert_eq!(
            prepared(input, Use::Stored).map(|secret| text(&secret)),
            Err(Refusal::Unassigned { at: 2 })
        );
        assert_eq!(query(input).expect("prepared"), input);
        assert_eq!(
            prepared("user", Use::Stored)
                .expect("prepared")
                .expose_secret(),
            b"user"
        );
    }

    /// Verifies: REQ-PDF-219. Technique: boundary value, the
    /// compatibility form that grows most. Oracle: UAX #15 (U+FDFA
    /// decomposes to eighteen characters, thirty-three bytes).
    #[test]
    fn a_compatibility_form_grows_to_its_whole_decomposition() {
        let grown = prepared("\u{FDFA}", Use::Query).expect("prepared");
        assert_eq!(grown.expose_secret().len(), 33);
        assert_eq!(text(&grown).chars().count(), 18);
    }

    /// Verifies: REQ-PDF-219. Technique: boundary value analysis, the
    /// longest password prepared and one byte more. Oracle: the bound's
    /// statement, [`INPUT_MOST`] bytes of UTF-8.
    #[test]
    fn a_password_past_the_most_bytes_is_refused_before_it_is_prepared() {
        let longest = "a".repeat(INPUT_MOST);
        let prepared_longest = prepared(&longest, Use::Query).expect("prepared");
        assert_eq!(prepared_longest.expose_secret().len(), INPUT_MOST);
        for usage in [Use::Query, Use::Stored] {
            assert_eq!(
                prepared(&format!("{longest}a"), usage).map(|_| ()),
                Err(Refusal::TooLong { most: INPUT_MOST })
            );
        }
        // Bytes, not characters: 512 two-byte characters are the most.
        let wide = "\u{e4}".repeat(INPUT_MOST / 2);
        assert!(prepared(&wide, Use::Query).is_ok());
        assert!(prepared(&format!("{wide}a"), Use::Query).is_err());
    }

    /// Verifies: REQ-PDF-219. Technique: example-based, the three steps of
    /// Form KC -- a run of non-starters put in canonical order, a mark
    /// composed past one of a lower class, a mark with nothing to compose
    /// with left, a Hangul syllable composed of its jamo. Oracle: UAX #15's
    /// examples and the
    /// workspace's normaliser (`nfkc`).
    #[test]
    fn the_form_is_reordered_and_composed_as_unicode_writes_it() {
        // Ogonek (class 202) before acute (230), whichever was typed first;
        // a composes with the ogonek, and the acute stays.
        for typed in ["a\u{301}\u{328}", "a\u{328}\u{301}"] {
            assert_eq!(query(typed).expect("prepared"), "\u{105}\u{301}");
        }
        // e, dot below (220), circumflex (230): both compose, in order.
        assert_eq!(query("e\u{302}\u{323}").expect("prepared"), "\u{1ec7}");
        // Two acutes: the first composes, the second has nothing to compose with.
        assert_eq!(query("a\u{301}\u{301}").expect("prepared"), "\u{e1}\u{301}");
        // Hangul: an L, a V and a T are one syllable.
        assert_eq!(
            query("\u{1100}\u{1161}\u{11a8}").expect("prepared"),
            "\u{ac01}"
        );
        for typed in [
            "a\u{301}\u{328}",
            "\u{1100}\u{1161}\u{11a8}",
            "\u{fdfa}",
            "\u{2168}",
        ] {
            let normaliser: String = typed.nfkc().collect();
            assert_eq!(query(typed).expect("prepared"), normaliser, "{typed:?}");
        }
    }

    /// Verifies: REQ-PDF-219. Technique: specification-based, the
    /// reading of the tables' lines. Oracle: RFC 3454's line forms.
    #[test]
    fn a_table_s_line_names_a_code_point_or_a_range() {
        assert_eq!(super::range("0221"), Some((0x221, 0x221)));
        assert_eq!(super::range("0234-024F"), Some((0x234, 0x24F)));
        assert_eq!(super::range("00AD; ; Map to nothing"), Some((0xAD, 0xAD)));
        assert_eq!(
            super::range("0080-009F; [CONTROL CHARACTERS]"),
            Some((0x80, 0x9F))
        );
        assert!(contains(&[(0x41, 0x5A)], 'M'));
        assert!(contains(&[(0x41, 0x5A)], 'A'));
        assert!(contains(&[(0x41, 0x5A)], 'Z'));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-PDF-219. Technique: property-based, any
        /// string. Oracle: invariant (a prepared password is in NFKC and
        /// holds no character of a prohibited table).
        #[test]
        fn any_prepared_password_is_in_nfkc_and_holds_no_prohibited_character(
            input in any::<String>(),
        ) {
            if let Ok(prepared) = prepared(&input, Use::Query) {
                let text = String::from_utf8(prepared.expose_secret().to_vec());
                prop_assert!(text.is_ok(), "UTF-8");
                let text = text.unwrap_or_default();
                prop_assert!(is_nfkc(&text));
                // Written in place, the bytes are the UTF-8 of the
                // characters as a string collects them.
                let collected: String = tables().mapped(&input).nfkc().collect();
                prop_assert_eq!(&text, &collected);
                let tables = tables();
                for character in collected.chars() {
                    for (table, ranges) in &tables.prohibited {
                        prop_assert!(!contains(ranges, character), "{table}");
                    }
                }
            }
        }

        /// Verifies: REQ-PDF-219. Technique: property-based, differential:
        /// strings of starters, combining marks of several classes, Hangul
        /// jamo and syllables and compatibility forms, where the order and
        /// the composition of Form KC are at stake. Oracle: the workspace's
        /// normaliser (`nfkc`), whose tables the preparation reads.
        #[test]
        fn the_preparation_normalises_as_the_normaliser_does(
            typed in prop::collection::vec(
                prop::sample::select(vec![
                    'a', 'e', 'o', 'A', 'U', '1', '\u{300}', '\u{301}', '\u{302}',
                    '\u{308}', '\u{31b}', '\u{323}', '\u{328}', '\u{345}', '\u{5b0}',
                    '\u{1100}', '\u{1161}', '\u{11a8}', '\u{ac00}', '\u{fdfa}',
                    '\u{2168}', '\u{fb01}', '\u{f73}', '\u{344}', '\u{3b1}',
                ]),
                0..16,
            ),
        ) {
            let typed: String = typed.into_iter().collect();
            if let Ok(prepared) = prepared(&typed, Use::Query) {
                let normaliser: String = tables().mapped(&typed).nfkc().collect();
                prop_assert_eq!(prepared.expose_secret(), normaliser.as_bytes());
            }
        }
    }
}
