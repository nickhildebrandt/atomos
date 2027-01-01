// SPDX-License-Identifier: Apache-2.0

//! Secret material laid out as a summary is, and written to a terminal
//! alone: [`Disclosure`], the project's recovery key's words shown once
//! (CLI-044, decision 0156).

use crate::Summary;
use crate::look::{self, Look};

/// Secret material atomos made and keeps nowhere, laid out as a summary is:
/// the project's recovery key's words, shown once. Written only to a
/// [`Terminal`] ([`crate::Output::disclose`]), and nothing formats it -- it
/// has no `Debug`:
///
/// ```compile_fail
/// fn said<T: std::fmt::Debug>() {}
/// said::<atomos_output::Disclosure>();
/// ```
///
/// **No copy of it is left unwiped.** Each glyph of its texts -- a
/// character, with the marks that combine with it -- is kept in secret
/// memory of its own, wiped when it goes, and its layout is made of none of
/// them: a text given is escaped, the escaped copy taken apart into glyphs
/// and wiped, the text given wiped too, and each glyph stands in the
/// summary the frame is laid out of as a mark of its place -- a character
/// of Unicode's private use, one column wide, or two for a glyph two
/// columns wide -- so that the frame is wrapped, padded and ruled of marks.
/// Only the frame written is made of the glyphs again, in secret memory of
/// its exact size, wiped once it is written straight to standard output
/// past the buffer its stream keeps. A text that needs escaping -- a
/// control character, which nothing atomos discloses holds -- may leave the
/// escaped copy's first buffer behind as it grows.
#[expect(
    missing_debug_implementations,
    reason = "it holds secret material: nothing is to format it into a log or a panic (CLI-044)"
)]
pub struct Disclosure {
    /// Its layout: the summary of its texts, each glyph a mark.
    summary: Summary,
    /// What each mark stands for, the `n`th mark the `n`th glyph: empty for
    /// the second column of a glyph two columns wide.
    glyphs: Vec<atomos_secret::SecretString>,
}

/// A table of a [`Disclosure`], its columns named, as [`crate::Table`] is
/// of a summary.
#[expect(
    missing_debug_implementations,
    reason = "it writes secret material: nothing is to format it into a log or a panic (CLI-044)"
)]
pub struct DisclosedTable<'a, const COLUMNS: usize> {
    /// The table of marks.
    table: crate::Table<'a, COLUMNS>,
    /// The disclosure's glyphs, which its cells' join.
    glyphs: &'a mut Vec<atomos_secret::SecretString>,
}

impl<const COLUMNS: usize> DisclosedTable<'_, COLUMNS> {
    /// A row: a cell for each column, left to right, as
    /// [`crate::Table::row`].
    pub fn row<C: Into<String>>(&mut self, cells: [C; COLUMNS]) -> &mut Self {
        let row = cells.map(|cell| marked(cell.into(), self.glyphs));
        self.table.row(row);
        self
    }
}

/// The first mark: Supplementary Private Use Area-A's first character, and
/// its last; then Area-B's. A disclosure of more glyphs than both hold --
/// 131,068 -- marks the rest with U+FFFD, shown as it is.
const MARKS: [(u32, u32); 2] = [(0xF_0000, 0xF_FFFD), (0x10_0000, 0x10_FFFD)];

impl Disclosure {
    /// A disclosure under a title, as [`Summary::new`].
    #[must_use]
    pub fn new(title: impl Into<String>) -> Self {
        let mut glyphs = Vec::new();
        let title = marked(title.into(), &mut glyphs);
        Self {
            summary: Summary::new(title),
            glyphs,
        }
    }

    /// A row of the list in the section begun last, as [`Summary::row`].
    pub fn row<C: Into<String>>(&mut self, cells: [C; 2]) -> &mut Self {
        let row = cells.map(|cell| marked(cell.into(), &mut self.glyphs));
        self.summary.row(row);
        self
    }

    /// A line of its own in the section begun last, as [`Summary::line`].
    pub fn line(&mut self, text: impl Into<String>) -> &mut Self {
        let line = marked(text.into(), &mut self.glyphs);
        self.summary.line(line);
        self
    }

    /// A new section, as [`Summary::section`].
    pub fn section(&mut self, heading: impl Into<String>) -> &mut Self {
        let heading = marked(heading.into(), &mut self.glyphs);
        self.summary.section(heading);
        self
    }

    /// A table, its columns named by `columns`, as [`Summary::table`].
    pub fn table<const COLUMNS: usize>(
        &mut self,
        columns: [&str; COLUMNS],
    ) -> DisclosedTable<'_, COLUMNS> {
        let columns = columns.map(|column| marked(column.to_owned(), &mut self.glyphs));
        DisclosedTable {
            table: self.summary.table(columns.each_ref().map(String::as_str)),
            glyphs: &mut self.glyphs,
        }
    }

    /// Whether it is laid out as `summary`, in the frame a log has: what a
    /// test holds a command's disclosure to, as it holds a summary to the
    /// one it expects. Compared as texts are, in no constant time: a
    /// layout's check, never a secret's.
    #[must_use]
    pub fn laid_as(&self, summary: &Summary) -> bool {
        let plain = Look::plain();
        self.framed(plain, look::PLAIN_WIDTH).expose_secret()
            == summary.framed(plain, look::PLAIN_WIDTH).as_bytes()
    }

    /// The frame, `width` wide, in `look`: laid out of its marks, then made
    /// of its glyphs in secret memory of its exact size, wiped when it goes.
    pub(crate) fn framed(&self, look: Look, width: usize) -> atomos_secret::Buffer {
        let framed = self.summary.framed(look, width);
        let length = framed
            .chars()
            .map(|character| self.glyph(character).map_or(character.len_utf8(), str::len))
            .sum();
        let mut out = atomos_secret::Buffer::with_capacity(length);
        let mut character_bytes = [0; 4];
        for character in framed.chars() {
            let made = match self.glyph(character) {
                Some(glyph) => glyph.as_bytes(),
                None => character.encode_utf8(&mut character_bytes).as_bytes(),
            };
            out.extend_from_slice(made);
        }
        out
    }

    /// The glyph `mark` stands for, where it is a mark.
    fn glyph(&self, mark: char) -> Option<&str> {
        let mut before = 0;
        for (first, last) in MARKS {
            let at = u32::from(mark);
            if (first..=last).contains(&at) {
                let index = usize::try_from(at - first).ok()? + before;
                return self
                    .glyphs
                    .get(index)
                    .map(atomos_secret::SecretBox::expose_secret);
            }
            before += usize::try_from(last - first + 1).ok()?;
        }
        None
    }
}

/// `given`, escaped as every text shown is, as marks: each glyph -- a
/// character and the characters of no width after it -- kept in `glyphs`,
/// in secret memory of its own, and a mark of it for each column it takes,
/// white space as it is. `given` and its escaped copy are wiped.
fn marked(mut given: String, glyphs: &mut Vec<atomos_secret::SecretString>) -> String {
    use atomos_secret::Zeroize as _;
    let escaped = atomos_secret::SecretString::from(crate::escaped(&given));
    given.zeroize();
    let text = escaped.expose_secret();
    let mut marks = String::new();
    // The glyph begun: where, and how many columns it takes.
    let mut begun: Option<(usize, usize)> = None;
    let mut ended = |begun: &mut Option<(usize, usize)>, end: usize, marks: &mut String| {
        if let Some((start, columns)) = begun.take() {
            for column in 0..columns.max(1) {
                let glyph = if column == 0 { &text[start..end] } else { "" };
                marks.push(mark(glyphs.len()));
                glyphs.push(atomos_secret::SecretString::from(glyph));
            }
        }
    };
    for ((at, character), (_, columns)) in text
        .char_indices()
        .zip(atomos_terminal_text::advances(text))
    {
        if character.is_whitespace() {
            ended(&mut begun, at, &mut marks);
            marks.push(character);
            continue;
        }
        match begun {
            // A glyph of no width so far takes this character in.
            Some((start, 0)) => begun = Some((start, columns)),
            // One of no width joins the glyph before.
            Some(_) if columns == 0 => {}
            _ => {
                ended(&mut begun, at, &mut marks);
                begun = Some((at, columns));
            }
        }
    }
    ended(&mut begun, text.len(), &mut marks);
    marks
}

/// The mark of the `index`th glyph: a character of private use, or U+FFFD
/// past the last.
fn mark(index: usize) -> char {
    let mut left = index;
    for (first, last) in MARKS {
        let room = usize::try_from(last - first + 1).unwrap_or(0);
        if left < room {
            return u32::try_from(left)
                .ok()
                .and_then(|left| char::from_u32(first + left))
                .unwrap_or(char::REPLACEMENT_CHARACTER);
        }
        left -= room;
    }
    char::REPLACEMENT_CHARACTER
}

/// Standard output, found to be a terminal: what a [`Disclosure`] is
/// written to, and nothing else is. Had only from
/// [`crate::Output::terminal`], asked before a command's first step, so
/// that a command that would show a secret to a pipe refuses before it
/// makes one.
#[derive(Debug)]
pub struct Terminal {
    /// Made in this crate alone.
    pub(crate) _found: (),
}

#[cfg(test)]
mod tests {
    use crate::Summary;
    use crate::look::Look;

    /// Verifies: CLI-044. Technique: differential. Oracle: reference.
    /// A disclosure has no `Debug`, and its `compile_fail` example fails for
    /// that reason alone: the example held to its twin, the same text for a
    /// summary, which has one; the twin compiles, and equals the example.
    #[test]
    fn a_disclosure_s_example_fails_for_its_missing_debug_alone() {
        // twin: begin
        fn said<T: std::fmt::Debug>() {}
        said::<crate::Summary>();
        // twin: end
        atomos_testkit::twin::held(
            include_str!("disclosure.rs"),
            "atomos_output::Disclosure",
            "crate::Summary",
        );
    }

    /// Verifies: CLI-044. Technique: partition. Oracle: relation.
    /// Secret material is laid out as every summary is (decision 0156), and no
    /// text its layout makes holds any of it: the frame is laid out of marks,
    /// and made of the glyphs in secret memory. A disclosure's glyphs -- ASCII,
    /// a letter of two code points, a mark of no width before its letter, one
    /// two columns wide, white space between words and a text wrapped -- and
    /// its parts -- a list's rows, a section, a table whose columns are named,
    /// a line -- at two widths, in colour and without; held to the frame of the
    /// summary of the same texts, the layout holding no letter of them, and
    /// each mark one column wide.
    #[test]
    fn a_disclosure_is_framed_as_a_summary_of_marks_that_hold_none_of_it() {
        let texts: [[&str; 2]; 3] = [
            ["1", "able"],
            ["2", "e\u{301}clair  \u{5e45} \u{301}e"],
            [
                "Notice",
                "Nobody will ask for these words, and a reason wraps them here",
            ],
        ];
        let columns = ["Place", "Word"];
        let mut summary = Summary::new("Recovery key to write down");
        let mut disclosure = super::Disclosure::new("Recovery key to write down");
        for row in &texts[..2] {
            summary.row(*row);
            disclosure.row(*row);
        }
        summary.section("Kept").row(texts[2]);
        disclosure.section("Kept").row(texts[2]);
        summary.table(columns).row(texts[0]).row(texts[1]);
        disclosure.table(columns).row(texts[0]).row(texts[1]);
        summary.line(texts[2][1]);
        disclosure.line(texts[2][1]);
        for width in [44, 80] {
            let framed = disclosure.framed(Look::new(false), width);
            assert_eq!(
                framed.expose_secret(),
                summary.framed(Look::new(false), width).as_bytes()
            );
            let layout = disclosure.summary.framed(Look::new(false), width);
            let letters = texts
                .iter()
                .flatten()
                .chain(&columns)
                .chain(&["Recovery key to write down", "Kept"])
                .flat_map(|text| text.chars())
                .filter(|character| character.is_alphanumeric());
            for letter in letters {
                assert!(!layout.contains(letter), "{letter:?} in {layout}");
            }
        }
        assert!(disclosure.laid_as(&summary));
        summary.line("one line more");
        assert!(!disclosure.laid_as(&summary));
        let coloured = disclosure.framed(Look::new(true), 44);
        assert!(
            coloured
                .expose_secret()
                .windows(2)
                .any(|pair| pair == b"\x1b["),
            "a coloured frame"
        );
        for index in [0, 65_533, 65_534, 131_067] {
            assert_eq!(
                atomos_terminal_text::columns(super::mark(index)),
                1,
                "mark {index}"
            );
            assert_ne!(super::mark(index), char::REPLACEMENT_CHARACTER);
        }
        assert_eq!(super::mark(131_068), char::REPLACEMENT_CHARACTER);
    }
}
