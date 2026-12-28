// SPDX-License-Identifier: Apache-2.0

//! A diagnostic as a compiler lays one out, and the text a person copies out
//! of a message.
//!
//! ```text
//! error[value-refused]: locale: missing the codeset
//!  --> gw.atomos.yaml:4:9
//!   |
//! 4 | locale: *****
//!   |         ^^^^^
//!   = expected: language_TERRITORY.UTF-8
//!   = help: a codeset is required, and it must be UTF-8
//! ```
//!
//! Its parts are typed, so that one place lays them out: a place it points
//! at (`-->`, and `:::` for another place of a contradiction), the lines of a
//! file shown in the gutter with what is refused marked beneath, what is
//! said of it (`=`), and a [`Verbatim`] block to copy. The gutter is as wide
//! as the widest line number shown and never narrower than leaves its `|`
//! and `=` at the hanging step ([`crate::look::STEP`]), where a message's
//! later lines stand: the marks of every diagnostic in one column.
//!
//! Where it is drawn, what it says -- a place, a `=` line -- is wrapped at
//! the terminal's width, its continuation under its text; a file's lines
//! and a block to copy never are, so that a mark stays under what it marks
//! and a snippet pasted is what was shown.

use std::fmt;
use std::ops::Range;

use atomos_terminal_text::{Margins, wrap};

/// A text written for a person to copy -- a configuration snippet, a command
/// line, a key or a digest -- as it is: never wrapped and never re-indented,
/// on every terminal and in a pipe alike. On a narrow terminal a line of it
/// runs past the edge whole, as a word too long for its line does (decision
/// 0028, 2026-12-13): a snippet re-indented is another structure once
/// pasted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verbatim {
    lines: Vec<String>,
}

impl Verbatim {
    /// The block of `text`, a line for each of its lines; the line feed it
    /// ends in, where it ends in one, ends its last line and adds none.
    #[must_use]
    pub fn new(text: &str) -> Self {
        Self {
            lines: text
                .strip_suffix('\n')
                .unwrap_or(text)
                .split('\n')
                .map(str::to_owned)
                .collect(),
        }
    }

    /// Its lines, as given.
    #[must_use]
    pub fn lines(&self) -> &[String] {
        &self.lines
    }

    /// Its lines escaped, as the display shows another's text.
    pub(crate) fn escaped(&self) -> Self {
        Self {
            lines: self.lines.iter().map(crate::escaped).collect(),
        }
    }
}

/// A diagnostic: a header, said after its entry's label, and its parts
/// below, laid out as a compiler lays them out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    header: String,
    parts: Vec<Part>,
}

/// One part of a diagnostic, below its header.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Part {
    /// A place it points at: `-->` for its own, `:::` for another place of
    /// a contradiction.
    Place { arrow: &'static str, at: String },
    /// Lines of a file, each with its number where it has one, and what of
    /// the last is marked beneath it.
    Excerpt {
        lines: Vec<(Option<u64>, String)>,
        mark: Option<Mark>,
    },
    /// What is said of it: `= <text>`.
    Said(String),
    /// A block to copy, under the text said before it.
    Block(Verbatim),
}

/// What of an excerpt's line is marked: the columns, the mark's character
/// and what it says beside it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Mark {
    columns: Range<usize>,
    character: char,
    note: Option<String>,
}

/// A line of a file a diagnostic shows ([`Diagnostic::excerpt`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Excerpt {
    /// Its number in its file, counted from one.
    pub number: u64,
    /// The line, masked as its producer masks it.
    pub text: String,
    /// What of it the diagnostic is about, in its characters counted from
    /// nought: what the mark stands under.
    pub marked: Range<usize>,
    /// Whether it is the diagnostic's own place (`^`) rather than another
    /// place of a contradiction (`-`).
    pub primary: bool,
    /// What the place contributes, said beside its mark.
    pub note: Option<String>,
}

impl Diagnostic {
    /// A diagnostic saying `header`, with nothing below it yet.
    #[must_use]
    pub fn new(header: impl Into<String>) -> Self {
        Self {
            header: header.into(),
            parts: Vec::new(),
        }
    }

    /// What it says after its label.
    #[must_use]
    pub fn header(&self) -> &str {
        &self.header
    }

    /// The same diagnostic, said of `context`: its header after it and a
    /// colon -- what the layers above a refusal add to it.
    #[must_use]
    pub fn within(mut self, context: &str) -> Self {
        if !context.is_empty() {
            self.header = format!("{context}: {}", self.header);
        }
        self
    }

    /// The place it is about: `--> <at>`.
    pub fn place(&mut self, at: impl Into<String>) -> &mut Self {
        self.parts.push(Part::Place {
            arrow: "-->",
            at: at.into(),
        });
        self
    }

    /// Another place a contradiction is between: `::: <at>`.
    pub fn related(&mut self, at: impl Into<String>) -> &mut Self {
        self.parts.push(Part::Place {
            arrow: ":::",
            at: at.into(),
        });
        self
    }

    /// A line of the file, numbered, with what it is about marked beneath
    /// it.
    pub fn excerpt(&mut self, line: Excerpt) -> &mut Self {
        let character = if line.primary { '^' } else { '-' };
        self.parts.push(Part::Excerpt {
            lines: vec![(Some(line.number), line.text)],
            mark: Some(Mark {
                columns: line.marked,
                character,
                note: line.note,
            }),
        });
        self
    }

    /// Lines to be written into the file where its place says, unnumbered
    /// and unmarked: what a person adds there.
    pub fn inserted(&mut self, lines: &Verbatim) -> &mut Self {
        self.parts.push(Part::Excerpt {
            lines: lines
                .lines
                .iter()
                .map(|line| (None, line.clone()))
                .collect(),
            mark: None,
        });
        self
    }

    /// What is said of it: `= <text>`.
    pub fn said(&mut self, text: impl Into<String>) -> &mut Self {
        self.parts.push(Part::Said(text.into()));
        self
    }

    /// A block to copy, under what was said before it.
    pub fn block(&mut self, block: Verbatim) -> &mut Self {
        self.parts.push(Part::Block(block));
        self
    }

    /// The same, every text in it escaped as the display shows another's.
    pub(crate) fn escaped(&self) -> Self {
        Self {
            header: crate::escaped(&self.header),
            parts: self
                .parts
                .iter()
                .map(|part| match part {
                    Part::Place { arrow, at } => Part::Place {
                        arrow,
                        at: crate::escaped(at),
                    },
                    Part::Excerpt { lines, mark } => Part::Excerpt {
                        lines: lines
                            .iter()
                            .map(|(number, text)| (*number, crate::escaped(text)))
                            .collect(),
                        mark: mark.as_ref().map(|mark| Mark {
                            note: mark.note.as_ref().map(crate::escaped),
                            ..mark.clone()
                        }),
                    },
                    Part::Said(text) => Part::Said(crate::escaped(text)),
                    Part::Block(block) => Part::Block(block.escaped()),
                })
                .collect(),
        }
    }

    /// The lines below its header as a terminal `width` wide shows them --
    /// what is said wrapped at it, the rest as it is -- and where no width
    /// is given, as a log has them: every line as it is.
    #[must_use]
    pub fn laid_out(&self, width: Option<usize>) -> Vec<String> {
        self.body(crate::look::STEP, width)
    }

    /// The lines below its header, the gutter's `|` and `=` at `step`:
    /// where `width` is given, what is said wrapped at it, the rest as it
    /// is; where it is not, every line as it is.
    fn body(&self, step: usize, width: Option<usize>) -> Vec<String> {
        let numbers = self
            .parts
            .iter()
            .filter_map(|part| match part {
                Part::Excerpt { lines, .. } => lines.iter().filter_map(|(number, _)| *number).max(),
                _ => None,
            })
            .max()
            .map_or(0, |number| number.to_string().len());
        let gutter = numbers.max(step.saturating_sub(1));
        let blank = " ".repeat(gutter);
        // What follows a mark, wrapped where drawn: its first word on the
        // mark's line whatever its width, the rest -- and a later line of
        // its own, drawn or not -- under its first.
        let marked = |mark: String, text: &str| -> Vec<String> {
            let under = mark.len();
            let mut lines = wrap(
                text,
                width.unwrap_or(usize::MAX),
                Margins {
                    first: under,
                    indent: under,
                    hang: 0,
                },
            )
            .into_iter();
            let first = lines.next().unwrap_or_default();
            std::iter::once(format!("{mark}{first}"))
                .chain(lines)
                .collect()
        };
        // A block stands a step in from where the text said before it
        // begins, after the gutter and its `= `.
        let block_at = " ".repeat(gutter + 3 + step);
        let mut body = Vec::new();
        for part in &self.parts {
            match part {
                Part::Place { arrow, at } => {
                    body.extend(marked(format!("{blank}{arrow} "), at));
                }
                Part::Excerpt { lines, mark } => {
                    body.push(format!("{blank} |"));
                    for (number, text) in lines {
                        let number = number.map_or_else(String::new, |number| number.to_string());
                        body.push(format!("{number:>gutter$} | {text}").trim_end().to_owned());
                    }
                    match mark {
                        Some(mark) => {
                            let note = mark
                                .note
                                .as_ref()
                                .map_or_else(String::new, |note| format!(" {note}"));
                            body.push(format!(
                                "{blank} | {}{}{note}",
                                " ".repeat(mark.columns.start),
                                mark.character.to_string().repeat(mark.columns.len())
                            ));
                        }
                        None => body.push(format!("{blank} |")),
                    }
                }
                Part::Said(text) => {
                    body.extend(marked(format!("{blank} = "), text));
                }
                Part::Block(block) => {
                    body.extend(block.lines.iter().map(|line| {
                        if line.is_empty() {
                            String::new()
                        } else {
                            format!("{block_at}{line}")
                        }
                    }));
                }
            }
        }
        body
    }
}

/// The diagnostic as a log has it: its header, and every line below it as
/// it is, nothing wrapped.
impl fmt::Display for Diagnostic {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.header)?;
        for line in self.laid_out(None) {
            write!(formatter, "\n{line}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Diagnostic, Excerpt, Verbatim};

    fn refused() -> Diagnostic {
        let mut said = Diagnostic::new("locale: missing the codeset");
        said.place("gw.yaml:4:9")
            .excerpt(Excerpt {
                number: 4,
                text: "locale: *****".to_owned(),
                marked: 8..13,
                primary: true,
                note: None,
            })
            .said("expected: language_TERRITORY.UTF-8")
            .said("help: a codeset is required");
        said
    }

    /// Technique: partition (a place, an excerpt marked, what is said).
    /// Oracle: rustc's layout (the rustc-dev-guide, "Errors and lints"):
    /// `-->` in the gutter, `|` and `=` after it.
    #[test]
    fn a_diagnostic_is_laid_out_as_a_compiler_lays_one_out() {
        assert_eq!(
            refused().body(2, None),
            [
                " --> gw.yaml:4:9",
                "  |",
                "4 | locale: *****",
                "  |         ^^^^^",
                "  = expected: language_TERRITORY.UTF-8",
                "  = help: a codeset is required",
            ]
        );
        assert_eq!(
            refused().to_string(),
            "locale: missing the codeset\n --> gw.yaml:4:9\n  |\n4 | locale: *****\n  |         \
             ^^^^^\n  = expected: language_TERRITORY.UTF-8\n  = help: a codeset is required"
        );
    }

    /// Technique: boundary (a line number one wider than the step's gutter,
    /// a related place marked with its note). Oracle: rustc's layout.
    #[test]
    fn the_gutter_widens_for_a_line_number_and_a_related_place_is_marked_apart() {
        let mut said = Diagnostic::new("two");
        said.place("gw.yaml:1:1")
            .excerpt(Excerpt {
                number: 1,
                text: "a: 1".to_owned(),
                marked: 0..1,
                primary: true,
                note: Some("this".to_owned()),
            })
            .related("gw.yaml:12:4")
            .excerpt(Excerpt {
                number: 12,
                text: "b: [x]".to_owned(),
                marked: 3..6,
                primary: false,
                note: None,
            });
        assert_eq!(
            said.body(2, None),
            [
                "  --> gw.yaml:1:1",
                "   |",
                " 1 | a: 1",
                "   | ^ this",
                "  ::: gw.yaml:12:4",
                "   |",
                "12 | b: [x]",
                "   |    ---",
            ]
        );
    }

    /// Technique: partition (what is said, wrapped; a block after it, at
    /// a width it does not fit). Oracle: the brief's items 1 and 2: the
    /// marks stay at their lines' start, what is said continues under its
    /// text, and a block is never wrapped or re-indented.
    #[test]
    fn what_is_said_wraps_under_its_text_and_a_block_never_wraps() {
        let mut said = Diagnostic::new("held");
        said.place("web.atomos.yaml, line 20, services.speaks")
            .said("mend it, or acknowledge it in the machine's file:")
            .block(Verbatim::new(
                "acknowledge:\n  - warning: reached-from-the-internet\n    because: <why>\n",
            ));
        assert_eq!(
            said.body(2, Some(24)),
            [
                " --> web.atomos.yaml,",
                "     line 20,",
                "     services.speaks",
                "  = mend it, or",
                "    acknowledge it in",
                "    the machine's file:",
                "      acknowledge:",
                "        - warning: reached-from-the-internet",
                "          because: <why>",
            ]
        );
    }

    /// Technique: boundary (a path wider than the line after its mark).
    /// Oracle: the brief's item 2: `-->` and `=` keep their first words on
    /// their line at forty columns, as the measurement of the refusals of
    /// docs/listings/refused/ chose the step by.
    #[test]
    fn a_mark_keeps_its_first_word_on_its_line_however_wide() {
        let mut said = Diagnostic::new("held");
        said.place("docs/listings/refused/public/web.atomos.yaml, line 20")
            .said("mend-it-by-a-word-too-wide-for-the-line and more");
        assert_eq!(
            said.body(2, Some(40)),
            [
                " --> docs/listings/refused/public/web.atomos.yaml,",
                "     line 20",
                "  = mend-it-by-a-word-too-wide-for-the-line",
                "    and more",
            ]
        );
    }

    /// Technique: partition (lines to insert, with an empty one; a step of
    /// four). Oracle: the layout of a choice not written
    /// (`atomos_config::choices`): its lines in the gutter, unnumbered.
    #[test]
    fn lines_to_insert_stand_in_the_gutter_unnumbered_and_unmarked() {
        let mut said = Diagnostic::new("`title` is not written");
        said.place("p.yaml, after line 19")
            .inserted(&Verbatim::new("title: <title>\n\n# more"))
            .said("or run:")
            .block(Verbatim::new("atomos project set title=<title>"));
        assert_eq!(
            said.body(4, None),
            [
                "   --> p.yaml, after line 19",
                "    |",
                "    | title: <title>",
                "    |",
                "    | # more",
                "    |",
                "    = or run:",
                "          atomos project set title=<title>",
            ]
        );
    }

    /// Technique: partition (a context, none). Oracle: specification
    /// ([`Diagnostic::within`]: the context first, `: ` between).
    #[test]
    fn a_diagnostic_within_a_context_says_it_first() {
        let said = Diagnostic::new("refused").within("reading gw.yaml");
        assert_eq!(said.header(), "reading gw.yaml: refused");
        assert_eq!(Diagnostic::new("refused").within("").header(), "refused");
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// A block to copy reads back byte for byte at forty, eighty and a
        /// hundred and twenty columns as in a log: whatever is said before
        /// it, its lines are the lines given, at one indent, never wrapped.
        #[test]
        fn a_block_reads_back_byte_for_byte_at_every_width(
            lines in proptest::collection::vec("[ ]{0,8}[!-~]([ -~]{0,70}[!-~])?", 1..8),
            said in "[a-z]{1,12}( [a-z]{1,12}){0,20}",
        ) {
            let block = Verbatim::new(&lines.join("\n"));
            let mut held = Diagnostic::new("held");
            held.place("web.atomos.yaml, line 20").said(said).block(block.clone());
            let logged = held.laid_out(None);
            let read_back = |laid: &[String]| -> Vec<String> {
                laid[laid.len() - block.lines().len()..]
                    .iter()
                    .map(|line| line.get(6..).unwrap_or_default().to_owned())
                    .collect()
            };
            proptest::prop_assert_eq!(read_back(&logged), block.lines());
            for width in [40, 80, 120] {
                let drawn = held.laid_out(Some(width));
                proptest::prop_assert_eq!(read_back(&drawn), block.lines(), "at {}", width);
            }
        }
    }

    /// Technique: boundary (a trailing line end, an empty line, nothing).
    /// Oracle: specification ([`Verbatim::new`]: one trailing line end is
    /// the text's end, every other line is kept).
    #[test]
    fn a_block_is_its_lines_as_given() {
        // An empty line of a block stays empty where it is laid out: no
        // indent of trailing spaces is written on it.
        let mut held = Diagnostic::new("held");
        held.block(Verbatim::new("a:\n\n  b: c"));
        assert_eq!(held.laid_out(None), ["      a:", "", "        b: c"]);
        assert_eq!(Verbatim::new("a\n  b\n").lines(), ["a", "  b"]);
        assert_eq!(Verbatim::new("a\n\n").lines(), ["a", ""]);
        assert_eq!(Verbatim::new("").lines(), [""]);
    }
}
