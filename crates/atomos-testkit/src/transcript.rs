// SPDX-License-Identifier: Apache-2.0

//! What a transcript shows, held to what the program printed: the one rule
//! for every transcript of the documentation and of the manual
//! (CONTRIBUTING.md §8 and §8a), so that a page in `docs/` and a page of
//! the manual can never read one notation two ways.
//!
//! The notation is trycmd's, and narrower where trycmd's is wide:
//!
//! - **Every line is held whole, in order**, and the output ends where the
//!   transcript does. White space at the end of a line is not held, as an
//!   editor strips it.
//! - **`...` on a line of its own** stands for any number of lines, none
//!   among them: what the page leaves out.
//! - **`[..]` stands for one field of the line**: one or more characters
//!   that are not white space -- a cache key, a digest, a duration, the
//!   rest of a box's border. White space beside it stands for any run of
//!   white space, so that a column the field fills keeps its width on the
//!   page. Every other character is held as it is: `[..]  2 min` does not
//!   pass `12 min`, and `error: [..]` does not pass an error of several
//!   words, which the page shows as it is.
//!
//! **The atomos Shell's checks** -- fish's `tests/checks`, which the Shell
//! keeps as its oracle (roadmap M24.47) -- are written in littlecheck's
//! notation, fish's own, and this module reads it too, so that the one
//! runner holds both kinds of transcript ([`Checks`]):
//!
//! - **Directives** stand in comments: `# RUN:`, `# REQUIRES:`, `# CHECK:`
//!   and `# CHECKERR:`, at a line's start or after anything on a line that
//!   does not begin with `#` (`echo a # CHECK: a`), white space allowed
//!   after the `#` and at least one character of it after the colon.
//! - **`RUN`** is the command line, for the shell, that runs the check,
//!   one or more; **`REQUIRES`** a command line that must end with status
//!   0 for the check to apply. In both, `%name` is replaced by what the
//!   runner names for the longest name that begins it, quoted for the
//!   shell, `%%` by `%` ([`substituted`]).
//! - **`CHECK`** holds a line of standard output, **`CHECKERR`** one of
//!   standard error, in order: each the line whole but for white space at
//!   either end, and within `{{` and `}}` a regular expression (the `regex`
//!   crate's syntax, which has no look-around and no back-references).
//!   Lines of white space alone are passed over where they are not held,
//!   and the output ends where its checks do ([`checked`]).

use std::fmt::Write as _;
use std::sync::LazyLock;

use regex::Regex;

/// A line of its own that stands for any number of lines.
pub const LINES_LEFT_OUT: &str = "...";

/// What stands for one field of a line.
pub const FIELD: &str = "[..]";

/// One part of a shown line, as [`line_holds`] reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part<'a> {
    /// Characters held as they are.
    Literal(&'a str),
    /// One or more characters of white space.
    Space,
    /// One or more characters that are not white space.
    Field,
}

/// The parts of `shown`, its white space at the end already gone.
fn parts(shown: &str) -> Vec<Part<'_>> {
    let pieces: Vec<&str> = shown.split(FIELD).collect();
    let last = pieces.len() - 1;
    let mut found = Vec::new();
    for (index, piece) in pieces.into_iter().enumerate() {
        let mut piece = piece;
        // White space after the field before it: any run of it.
        if index > 0 && piece.starts_with(char::is_whitespace) {
            found.push(Part::Space);
            piece = piece.trim_start();
        }
        if index == last {
            found.push(Part::Literal(piece));
            continue;
        }
        // White space before the field after it: any run of it.
        let trimmed = piece.trim_end();
        found.push(Part::Literal(trimmed));
        if trimmed.len() < piece.len() {
            found.push(Part::Space);
        }
        found.push(Part::Field);
    }
    found
}

/// Whether `said` is what `parts` stand for, to its end.
fn parts_hold(parts: &[Part<'_>], said: &str) -> bool {
    let Some((first, rest)) = parts.split_first() else {
        return said.is_empty();
    };
    let wanted: fn(char) -> bool = match first {
        Part::Literal(text) => {
            return said
                .strip_prefix(text)
                .is_some_and(|after| parts_hold(rest, after));
        }
        Part::Space => char::is_whitespace,
        Part::Field => |character: char| !character.is_whitespace(),
    };
    // Every length the run could have, the longest first.
    let run = said
        .char_indices()
        .find(|&(_, character)| !wanted(character))
        .map_or(said.len(), |(at, _)| at);
    let ends: Vec<usize> = said[..run]
        .char_indices()
        .map(|(at, _)| at)
        .skip(1)
        .chain(std::iter::once(run))
        .filter(|&end| end > 0)
        .collect();
    ends.into_iter()
        .rev()
        .any(|end| parts_hold(rest, &said[end..]))
}

/// Whether the line a transcript shows, `shown`, holds of a line the
/// program printed, `said`: each [`FIELD`] one field, white space beside
/// it any run of white space, every other character as it is.
#[must_use]
pub fn line_holds(shown: &str, said: &str) -> bool {
    parts_hold(&parts(shown.trim_end()), said.trim_end())
}

/// Where what a transcript shows stops holding of what was printed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Mismatch {
    /// A line the transcript shows that was not printed where it stands:
    /// its number in the transcript's output, from 1, and the line.
    #[error("its line {number}, `{line}`, is not printed where it stands")]
    NotPrinted {
        /// The line's number in the output shown, from 1.
        number: usize,
        /// The line, as the transcript shows it.
        line: String,
    },
    /// The program printed more after the transcript's last line, and the
    /// transcript does not leave it out with [`LINES_LEFT_OUT`].
    #[error("the program prints `{line}` after the last line it shows, and it leaves nothing out")]
    PrintsMore {
        /// The first line printed after the last the transcript shows.
        line: String,
    },
}

/// Whether the output a transcript shows, `shown`, holds of what the
/// program printed, `said`: every line in order and whole, each
/// [`LINES_LEFT_OUT`] any number of lines, and nothing after the last.
///
/// # Errors
///
/// The first line shown that no way of reading the transcript finds where
/// it stands, or the first line printed after the last one shown.
pub fn holds(shown: &str, said: &str) -> Result<(), Mismatch> {
    let shown: Vec<&str> = shown.lines().collect();
    let said: Vec<&str> = said.lines().collect();
    // Where the transcript's first lines can have ended in what was
    // printed: after every shown line, every count of printed lines that
    // the lines before it can stand for.
    let mut reached = vec![false; said.len() + 1];
    reached[0] = true;
    for (index, line) in shown.iter().enumerate() {
        let mut next = vec![false; said.len() + 1];
        if line.trim() == LINES_LEFT_OUT {
            let first = reached.iter().position(|&at| at).unwrap_or(said.len());
            next[first..].fill(true);
        } else {
            for (at, printed) in said.iter().enumerate() {
                next[at + 1] = reached[at] && line_holds(line, printed);
            }
        }
        if !next.contains(&true) {
            return Err(Mismatch::NotPrinted {
                number: index + 1,
                line: (*line).to_owned(),
            });
        }
        reached = next;
    }
    if reached[said.len()] {
        return Ok(());
    }
    let last = reached.iter().rposition(|&at| at).unwrap_or(0);
    Err(Mismatch::PrintsMore {
        line: said.get(last).copied().unwrap_or_default().to_owned(),
    })
}

/// An expression, built once, or why it could not be.
type Pattern = LazyLock<Result<Regex, regex::Error>>;

/// A `RUN` directive, as littlecheck finds it: its command line.
static RUN: Pattern = LazyLock::new(|| directive("RUN"));

/// A `REQUIRES` directive: its command line.
static REQUIRES: Pattern = LazyLock::new(|| directive("REQUIRES"));

/// A `CHECK` directive: what it holds of a line of standard output.
static CHECK: Pattern = LazyLock::new(|| directive("CHECK"));

/// A `CHECKERR` directive: what it holds of a line of standard error.
static CHECKERR: Pattern = LazyLock::new(|| directive("CHECKERR"));

/// A regular expression within a check's line, `{{` to the first `}}`.
static WITHIN_BRACES: Pattern = LazyLock::new(|| Regex::new(r"\{\{(.*?)\}\}"));

/// A name to replace in a command line: `%` and the name, or `%%`.
static NAMED: Pattern = LazyLock::new(|| Regex::new(r"%(%|[a-zA-Z0-9_-]+)"));

/// A word the shell reads as it is: nothing in it but ASCII letters,
/// digits and `_@%+=:,./-`.
static PLAIN_WORD: Pattern = LazyLock::new(|| Regex::new(r"\A[A-Za-z0-9_@%+=:,./-]+\z"));

/// The directive `name` and what follows it, on a line without its line
/// feed: at the line's start, or after anything on a line that does not
/// begin with `#`, then `#`, any white space, the name, `:` and white
/// space -- littlecheck's own expression.
fn directive(name: &str) -> Result<Regex, regex::Error> {
    Regex::new(&format!(r"\A(?:[^#].*)?#\s*{name}:\s+(.*)\z"))
}

/// The expression `pattern` built once, or the reason it could not be,
/// which is the module's own: a refusal of no file.
fn built(pattern: &'static Pattern) -> Result<&'static Regex, Refused> {
    pattern
        .as_ref()
        .map_err(|error| Refused::Expression(atomos_error::said(error)))
}

/// A command line of a check, as a directive gives it: `RUN` or `REQUIRES`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Directive {
    /// Its line in the check's file, from 1.
    pub line: usize,
    /// The command line, its names not yet replaced.
    pub text: String,
}

/// What a `CHECK` or a `CHECKERR` holds of one line of output.
#[derive(Debug, Clone)]
pub struct Check {
    /// Its line in the check's file, from 1.
    line: usize,
    /// What the directive says, as written.
    text: String,
    /// The whole line it holds: white space at either end, then the
    /// literal parts and the expressions in turn.
    pattern: Regex,
}

impl Check {
    /// What the directive on `line` says, `text`: each part outside `{{`
    /// and `}}` held as it is, each within them a regular expression.
    fn read(line: usize, text: &str) -> Result<Self, Refused> {
        let mut pattern = String::from(r"\A[\s\x1c-\x1f]*");
        let mut rest = 0;
        for braces in built(&WITHIN_BRACES)?.captures_iter(text) {
            let (Some(whole), Some(expression)) = (braces.get(0), braces.get(1)) else {
                continue;
            };
            let literal = &text[rest..whole.start()];
            if rest > 0 && literal.starts_with('}') {
                return Err(Refused::Ambiguous { line });
            }
            let _ = write!(pattern, "(?:{})", regex::escape(literal));
            Regex::new(expression.as_str()).map_err(|error| Refused::Invalid {
                line,
                expression: expression.as_str().to_owned(),
                why: atomos_error::said(&error),
            })?;
            let _ = write!(pattern, "(?:{})", expression.as_str());
            rest = whole.end();
        }
        let literal = &text[rest..];
        if rest > 0 && literal.starts_with('}') {
            return Err(Refused::Ambiguous { line });
        }
        let _ = write!(pattern, r"(?:{})[\s\x1c-\x1f]*\z", regex::escape(literal));
        let pattern = Regex::new(&pattern).map_err(|error| Refused::Invalid {
            line,
            expression: text.to_owned(),
            why: atomos_error::said(&error),
        })?;
        Ok(Self {
            line,
            text: text.to_owned(),
            pattern,
        })
    }

    /// Its line in the check's file, from 1.
    #[must_use]
    pub const fn line(&self) -> usize {
        self.line
    }

    /// What the directive says, as written.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Whether it holds of `said`, a line of output without its line feed.
    #[must_use]
    pub fn holds(&self, said: &str) -> bool {
        self.pattern.is_match(said)
    }
}

/// A check of the atomos Shell's, as its file says it in littlecheck's
/// notation (the module's head): the command lines that run it and that it
/// requires, and what it holds of each stream.
#[derive(Debug, Clone)]
pub struct Checks {
    /// The command lines that run the check, in order: one at least.
    pub runs: Vec<Directive>,
    /// The command lines that must end with status 0 for it to apply.
    pub requires: Vec<Directive>,
    /// What it holds of standard output, line by line.
    pub stdout: Vec<Check>,
    /// What it holds of standard error, line by line.
    pub stderr: Vec<Check>,
}

/// Why a check's file is not one: refused before anything runs.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    /// The file has no `RUN` directive, so nothing would run.
    #[error("it has no `# RUN:` line: nothing would run")]
    NoRun,
    /// A command line of nothing but white space.
    #[error("its line {line} gives a command line of white space alone")]
    EmptyCommand {
        /// The directive's line, from 1.
        line: usize,
    },
    /// A regular expression the `regex` crate does not read.
    #[error("its line {line}: `{expression}` is no regular expression the runner reads: {why}")]
    Invalid {
        /// The directive's line, from 1.
        line: usize,
        /// The expression, or the line where it is the whole line's.
        expression: String,
        /// What the `regex` crate says of it.
        why: String,
    },
    /// `}}}`: the expression's end and a `}` after it, which read two ways.
    #[error(
        "its line {line} has `}}}}` and a `}}` after it, which reads two ways: write `{{{{[}}]}}}}` for the `}}`"
    )]
    Ambiguous {
        /// The directive's line, from 1.
        line: usize,
    },
    /// One of the module's own expressions could not be built.
    #[error("the transcript module's own expression could not be built: {0}")]
    Expression(String),
}

impl Checks {
    /// The check `text`, a file in littlecheck's notation, its directives
    /// found as littlecheck finds them: on lines ending in a line feed.
    ///
    /// # Errors
    ///
    /// A file without a `RUN` line or with a blank one, and a check whose
    /// expression is none the `regex` crate reads or reads two ways.
    pub fn read(text: &str) -> Result<Self, Refused> {
        let mut checks = Self {
            runs: Vec::new(),
            requires: Vec::new(),
            stdout: Vec::new(),
            stderr: Vec::new(),
        };
        let (run, requires) = (built(&RUN)?, built(&REQUIRES)?);
        let (check, checkerr) = (built(&CHECK)?, built(&CHECKERR)?);
        for (index, line) in text.split_inclusive('\n').enumerate() {
            let number = index + 1;
            let Some(line) = line.strip_suffix('\n') else {
                continue;
            };
            let found = |pattern: &Regex| {
                pattern
                    .captures(line)
                    .and_then(|found| found.get(1))
                    .map(|said| said.as_str().to_owned())
            };
            if let Some(command) = found(run) {
                checks.runs.push(command_line(number, command)?);
            }
            if let Some(command) = found(requires) {
                checks.requires.push(command_line(number, command)?);
            }
            if let Some(held) = found(check) {
                checks.stdout.push(Check::read(number, &held)?);
            }
            if let Some(held) = found(checkerr) {
                checks.stderr.push(Check::read(number, &held)?);
            }
        }
        if checks.runs.is_empty() {
            return Err(Refused::NoRun);
        }
        Ok(checks)
    }
}

/// The command line `text` of the directive on `line`, refused where it is
/// white space alone.
fn command_line(line: usize, text: String) -> Result<Directive, Refused> {
    if text.trim().is_empty() {
        return Err(Refused::EmptyCommand { line });
    }
    Ok(Directive { line, text })
}

/// `text` with each `%name` replaced by the value of the longest of the
/// `names` that begins it, the rest of the name after it, quoted as the
/// shell reads one word; a name none begins, its `%` taken away; and `%%`
/// by `%`. littlecheck's substitution, which the runner hands its paths by.
#[must_use]
pub fn substituted(text: &str, names: &[(&str, &str)]) -> String {
    let mut ordered: Vec<(&str, &str)> = names.to_vec();
    ordered.push(("%", "%"));
    ordered.sort_by_key(|(name, _)| std::cmp::Reverse(name.len()));
    let Ok(naming) = built(&NAMED) else {
        return text.to_owned();
    };
    naming
        .replace_all(text, |found: &regex::Captures<'_>| {
            let name = found.get(1).map_or("", |name| name.as_str());
            ordered
                .iter()
                .find(|(key, _)| name.starts_with(key))
                .map_or_else(
                    || name.to_owned(),
                    |(key, value)| quoted(&format!("{value}{}", &name[key.len()..])),
                )
        })
        .into_owned()
}

/// `word` as the shell reads it as one word: as it is where it holds only
/// characters the shell takes literally, else within single quotes, each
/// of its own written `'"'"'`.
fn quoted(word: &str) -> String {
    if word.is_empty() {
        return "''".to_owned();
    }
    if built(&PLAIN_WORD).is_ok_and(|plain| plain.is_match(word)) {
        return word.to_owned();
    }
    format!("'{}'", word.replace('\'', r#"'"'"'"#))
}

/// `bytes` as text, as littlecheck reads a program's output: UTF-8, each
/// byte that is none written `\x` and its two hexadecimal digits.
#[must_use]
pub fn decoded(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        text.push_str(chunk.valid());
        for byte in chunk.invalid() {
            let _ = write!(text, "\\x{byte:02x}");
        }
    }
    text
}

/// Whether `line` is white space alone, as Python's `str.isspace` counts
/// it: Unicode's white space and the four separators U+001C to U+001F.
fn blank(line: &str) -> bool {
    line.chars()
        .all(|character| character.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&character))
}

/// Where the checks of one stream stop holding of what was printed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unmet {
    /// A check met a line it does not hold of: the first such.
    #[error(
        "the check on line {check}, `{wants}`, does not hold of line {line} of the output, `{said}`"
    )]
    Mismatch {
        /// The check's line in its file, from 1.
        check: usize,
        /// What the check says.
        wants: String,
        /// The output's line, from 1.
        line: usize,
        /// That line.
        said: String,
    },
    /// A check after the output's last line.
    #[error("the check on line {check}, `{wants}`, has no output left to hold of")]
    NothingLeft {
        /// The check's line in its file, from 1.
        check: usize,
        /// What the check says.
        wants: String,
    },
    /// Output after the last check: its first line that is not blank.
    #[error("line {line} of the output, `{said}`, is held by no check: the checks end before it")]
    Unchecked {
        /// The output's line, from 1.
        line: usize,
        /// That line.
        said: String,
    },
}

/// Whether `checks` hold of `said`, one stream's output, as littlecheck
/// holds them: each check of the next line, a blank line passed over
/// where the check does not hold of it, and every line held.
///
/// # Errors
///
/// The first check that met a line it does not hold of; else the first
/// line printed after the last check, or the first check left with no
/// output.
pub fn checked(checks: &[Check], said: &[u8]) -> Result<(), Unmet> {
    let said = decoded(said);
    let lines: Vec<&str> = said.split('\n').collect();
    let (mut line, mut check) = (0, 0);
    let mut first = None;
    while let (Some(text), Some(wanted)) = (lines.get(line), checks.get(check)) {
        if wanted.holds(text) {
            check += 1;
        } else if blank(text) {
            line += 1;
            continue;
        } else {
            first.get_or_insert(Unmet::Mismatch {
                check: wanted.line,
                wants: wanted.text.clone(),
                line: line + 1,
                said: (*text).to_owned(),
            });
            check += 1;
        }
        line += 1;
    }
    while lines.get(line).is_some_and(|rest| blank(rest)) {
        line += 1;
    }
    if let Some(unmet) = first {
        return Err(unmet);
    }
    if let Some(rest) = lines.get(line) {
        return Err(Unmet::Unchecked {
            line: line + 1,
            said: (*rest).to_owned(),
        });
    }
    if let Some(left) = checks.get(check) {
        return Err(Unmet::NothingLeft {
            check: left.line,
            wants: left.text.clone(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Mismatch, holds, line_holds};

    const ROW: &str = "\u{2502} 2.   bus        [..]          2 min   Install \u{2502}";

    #[test]
    fn a_field_is_one_value_and_the_white_space_beside_it_any_run() {
        assert!(line_holds(
            ROW,
            "\u{2502} 2.   bus        3f1c09ab77de  2 min   Install \u{2502}"
        ));
        assert!(
            line_holds(
                ROW,
                "\u{2502} 2.   bus        3f1c  2 min   Install \u{2502}"
            ),
            "a shorter key, its column narrower"
        );
        assert!(line_holds(
            "atomos 0.1.0 ([..] [..])",
            "atomos 0.1.0 (7d6ca9a5fba5136ca01cf9e01841ccc61f334bbf-dirty 2026-12-13)"
        ));
        assert!(line_holds(
            " \u{2713} [1/1] Read settings                [..] s",
            " \u{2713} [1/1] Read settings     0.0 s"
        ));
        assert!(
            line_holds(
                "\u{250c}\u{2500} Configuration valid \u{2500}[..]",
                "\u{250c}\u{2500} Configuration valid \u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2510}"
            ),
            "the rest of a border is one field"
        );
        assert!(
            line_holds(
                "\u{2502} File   ./a.yaml [..]",
                "\u{2502} File   ./a.yaml        \u{2502}"
            ),
            "the rest of a box's row: its white space and its border"
        );
        assert!(line_holds("[..]", "anything"));
    }

    #[test]
    fn a_field_is_never_white_space_more_or_less_nor_another_character() {
        for (said, why) in [
            (
                "\u{2502} 2.   bus        3f1c09ab77de  12 min   Install \u{2502}",
                "a count beside a field is held",
            ),
            (
                "\u{2502} 2.   busybox    3f1c09ab77de  2 min   Install \u{2502}",
                "the text before a field is held",
            ),
            (
                "\u{2502} 2.   bus        3f1c 09ab77de  2 min   Install \u{2502}",
                "a field holds no white space",
            ),
            (
                "\u{2502} 2.   bus                     2 min   Install \u{2502}",
                "a field is never empty",
            ),
            (
                "x \u{2502} 2.   bus        3f1c09ab77de  2 min   Install \u{2502}",
                "the line is held from its start",
            ),
            (
                "\u{2502} 2.   bus        3f1c09ab77de  2 min   Install \u{2502} x",
                "the line is held to its end",
            ),
        ] {
            assert!(!line_holds(ROW, said), "{why}: {said}");
        }
        assert!(!line_holds(
            "atomos 0.1.0 ([..] [..])",
            "atomos 0.1.10 (7d6ca9a5 2026-12-13)"
        ));
        assert!(!line_holds(
            "atomos 0.1.0 ([..] [..])",
            "atomos 0.1.0 (unknown)"
        ));
        assert!(
            !line_holds(
                " \u{2713} [1/1] Read settings     [..] s",
                " \u{2713} [1/1] Read settings     cached"
            ),
            "the unit after a field is held"
        );
        assert!(
            !line_holds("error: [..]", "error: the file is not there"),
            "an error of several words is shown as it is"
        );
        assert!(
            !line_holds("a  b", "a b"),
            "white space away from a field is held as it is"
        );
        assert!(!line_holds("[..]", ""), "a field is one character at least");
    }

    #[test]
    fn every_other_character_is_held_as_it_is() {
        let shown = "a.b*c (d) [e] {f} |g| ^h$ \\i [.] [..";
        assert!(line_holds(shown, shown));
        assert!(!line_holds(shown, "axb*c (d) [e] {f} |g| ^h$ \\i [.] [.."));
        assert!(
            line_holds("trailing   ", "trailing"),
            "white space at the end is not held"
        );
        assert!(line_holds("trailing", "trailing \t"));
        assert!(
            line_holds("\u{e9} [..] \u{fc}", "\u{e9} \u{df}\u{f1} \u{fc}"),
            "a field of characters beyond ASCII"
        );
    }

    #[test]
    fn the_output_is_held_whole_and_in_order() {
        assert_eq!(holds("a\nb\n", "a\nb\n"), Ok(()));
        assert_eq!(holds("", ""), Ok(()));
        assert_eq!(
            holds("b\na\n", "a\nb\n"),
            Err(Mismatch::NotPrinted {
                number: 1,
                line: "b".to_owned()
            }),
            "in order"
        );
        assert_eq!(
            holds("a\n", "a\nb\n"),
            Err(Mismatch::PrintsMore {
                line: "b".to_owned()
            }),
            "to its end"
        );
        assert_eq!(
            holds("a\nc\n", "a\nb\nc\n"),
            Err(Mismatch::NotPrinted {
                number: 2,
                line: "c".to_owned()
            }),
            "a line left out is left out with `...`"
        );
        assert_eq!(
            holds("a\nb\n", "a\n"),
            Err(Mismatch::NotPrinted {
                number: 2,
                line: "b".to_owned()
            }),
            "a line not printed at all"
        );
        assert_eq!(
            holds("", "a\n"),
            Err(Mismatch::PrintsMore {
                line: "a".to_owned()
            })
        );
    }

    #[test]
    fn lines_left_out_are_any_number_of_lines() {
        assert_eq!(holds("a\n...\nd\n", "a\nb\nc\nd\n"), Ok(()));
        assert_eq!(holds("a\n...\nb\n", "a\nb\n"), Ok(()), "or none");
        assert_eq!(holds("...\n", ""), Ok(()));
        assert_eq!(holds("...\nz\n", "z\ny\nz\n"), Ok(()), "to the last z");
        assert_eq!(holds("a\n  ...  \n", "a\nb\nc\n"), Ok(()));
        assert_eq!(
            holds("x\n...\n", "a\n"),
            Err(Mismatch::NotPrinted {
                number: 1,
                line: "x".to_owned()
            })
        );
        assert_eq!(
            holds("...\nz\ny\n", "z\ny\nz\n"),
            Err(Mismatch::PrintsMore {
                line: "z".to_owned()
            }),
            "the output ends where the transcript does"
        );
        assert_eq!(
            holds("a ... b\n", "a\n"),
            Err(Mismatch::NotPrinted {
                number: 1,
                line: "a ... b".to_owned()
            }),
            "`...` within a line is held as it is"
        );
    }

    #[test]
    fn a_mismatch_says_the_line() {
        assert_eq!(
            Mismatch::NotPrinted {
                number: 3,
                line: "x".to_owned()
            }
            .to_string(),
            "its line 3, `x`, is not printed where it stands"
        );
        assert_eq!(
            Mismatch::PrintsMore {
                line: "y".to_owned()
            }
            .to_string(),
            "the program prints `y` after the last line it shows, and it leaves nothing out"
        );
    }

    mod littlecheck {
        use crate::transcript::{Checks, Refused, Unmet, checked, decoded, substituted};

        /// `text` read as a check, which it is.
        fn read(text: &str) -> Checks {
            Checks::read(text)
                .unwrap_or_else(|refused| panic!("{text:?}: {}", atomos_error::said(&refused)))
        }

        /// Verifies: REQ-TEST-888. Technique: partition -- each directive
        /// at a line's start, after code, with and without white space after
        /// the `#`. Oracle: littlecheck's expressions, as fish's
        /// `tests/littlecheck.py` writes them.
        #[test]
        fn each_directive_is_found_at_a_line_s_start_and_after_code() {
            let checks = read(
                "#RUN: %fish %s\n\
                 # REQUIRES: command -v tmux\n\
                 echo a # CHECK: a\n\
                 #  CHECK: b\n\
                 echo c >&2 #CHECKERR: c\n",
            );
            let runs: Vec<(usize, &str)> = checks
                .runs
                .iter()
                .map(|run| (run.line, run.text.as_str()))
                .collect();
            assert_eq!(runs, [(1, "%fish %s")]);
            assert_eq!(checks.requires.len(), 1);
            assert_eq!(checks.requires[0].text, "command -v tmux");
            let stdout: Vec<(usize, &str)> = checks
                .stdout
                .iter()
                .map(|check| (check.line, check.text.as_str()))
                .collect();
            assert_eq!(stdout, [(3, "a"), (4, "b")]);
            let stderr: Vec<&str> = checks
                .stderr
                .iter()
                .map(|check| check.text.as_str())
                .collect();
            assert_eq!(stderr, ["c"], "CHECKERR is no CHECK, and CHECK no CHECKERR");
        }

        /// Verifies: REQ-TEST-888. Technique: partition -- the forms that
        /// are no directive. Oracle: littlecheck's expressions.
        #[test]
        fn a_directive_needs_white_space_after_its_colon_a_line_feed_and_no_hash_before_its_own() {
            let checks = read(
                "#RUN: %fish %s\n\
                 #CHECK:a\n\
                 # comment # CHECK: x\n\
                 # CHECKS: y\n\
                 #REQUIRES:a\n\
                 # comment # REQUIRES: x\n\
                 # REQUIRESX: y\n\
                 #CHECKERR:a\n\
                 # comment # CHECKERR: x\n\
                 # CHECKERRS: y\n\
                 #CHECK: last",
            );
            assert!(
                checks.stdout.is_empty() && checks.requires.is_empty() && checks.stderr.is_empty(),
                "no space after the colon; a line beginning with `#` and the \
                 directive later on it; another word; a last line without its \
                 line feed -- of CHECK, REQUIRES and CHECKERR alike: {checks:?}"
            );
            assert_eq!(
                Checks::read("echo a\n# CHECK: a\n").err(),
                Some(Refused::NoRun)
            );
            assert_eq!(
                Checks::read("# RUN: \t\n").err(),
                Some(Refused::EmptyCommand { line: 1 })
            );
        }

        /// Verifies: REQ-TEST-888. Technique: partition -- literal parts,
        /// expressions, white space at the ends. Oracle: littlecheck's
        /// reading of a check, a literal escaped and each `{{...}}` an
        /// expression, the line anchored but for white space at its ends.
        #[test]
        fn a_check_holds_its_literal_parts_as_they_are_and_its_braces_as_an_expression() {
            let checks = read(
                "#RUN: x\n\
                 #CHECK: pid {{\\d+}} (a.b)\n\
                 #CHECK: {{^}}  indented\n\
                 #CHECK: {{a|b}}c\n",
            );
            let [pid, indented, alternation] = checks.stdout.as_slice() else {
                panic!("three checks: {:?}", checks.stdout);
            };
            assert!(pid.holds("pid 42 (a.b)"));
            assert!(
                pid.holds("  pid 42 (a.b)  "),
                "white space at either end is not held"
            );
            assert!(
                pid.holds("\u{1f}pid 42 (a.b)\u{1c}"),
                "the separators U+001C to U+001F are white space, as Python's `\\s` reads them"
            );
            assert!(
                !pid.holds("pid 42 (axb)"),
                "`.` outside the braces is a dot"
            );
            assert!(!pid.holds("pid x (a.b)"));
            assert!(
                !pid.holds("pid 42 (a.b) more"),
                "the line is held to its end"
            );
            assert!(indented.holds("  indented"));
            assert!(
                !indented.holds("indented"),
                "`{{{{^}}}}` holds the white space at the start"
            );
            assert!(alternation.holds("ac") && alternation.holds("bc"));
            assert!(
                !alternation.holds("a"),
                "an expression is a group of its own"
            );
        }

        /// Verifies: REQ-TEST-888. Technique: error guessing -- the two
        /// readings of `}}}` and an expression outside the crate's syntax.
        /// Oracle: littlecheck's refusal of the first; the `regex` crate's
        /// of look-around.
        #[test]
        fn an_ambiguous_or_unread_expression_is_refused_naming_its_line() {
            assert_eq!(
                Checks::read("#RUN: x\n#CHECK: {{a}}}\n").err(),
                Some(Refused::Ambiguous { line: 2 })
            );
            assert!(matches!(
                Checks::read("#RUN: x\n\n#CHECK: {{(?!b).}}\n").err(),
                Some(Refused::Invalid { line: 3, ref expression, .. }) if expression == "(?!b)."
            ));
            let written = read("#RUN: x\n#CHECK: {{a}}{{[}]}}\n").stdout;
            assert!(
                written[0].holds("a}"),
                "a `}}` after an expression, written as one of its own"
            );
            let before = read("#RUN: x\n#CHECK: }{{b}}\n#CHECK: }a\n").stdout;
            assert!(
                before[0].holds("}b") && before[1].holds("}a"),
                "a `}}` that begins the line, before any expression, is no expression's end, \
                 and held as it is"
            );
        }

        /// Verifies: REQ-TEST-888. Technique: state-transition -- held,
        /// passed over, mismatched, left over. Oracle: littlecheck's
        /// `TestRun.check`.
        #[test]
        fn the_output_is_held_line_by_line_and_blank_lines_are_passed_over_where_unheld() {
            let checks = read("#RUN: x\n#CHECK: a\n#CHECK: \n#CHECK: b\n").stdout;
            assert_eq!(
                checked(&checks, b"a\n\nb\n"),
                Ok(()),
                "a check of a blank line"
            );
            assert_eq!(
                checked(&checks[..1], b"\n \na\n\n"),
                Ok(()),
                "blank lines before and after"
            );
            assert_eq!(checked(&[], b""), Ok(()));
            assert_eq!(checked(&[], b"\n\t\n"), Ok(()));
            assert_eq!(
                checked(&checks[..1], b"\x1c\x1f\na\n\x1d\n"),
                Ok(()),
                "a line of the separators U+001C to U+001F alone is blank, as Python's \
                 `str.isspace` reads it"
            );
            assert_eq!(
                checked(&[], b"\x1e\n"),
                Ok(()),
                "a separator alone after the last check is nothing left unheld"
            );
            assert_eq!(
                checked(&checks, b"a\nx\nb\n"),
                Err(Unmet::Mismatch {
                    check: 3,
                    wants: String::new(),
                    line: 2,
                    said: "x".to_owned(),
                }),
                "the first line a check does not hold of"
            );
            assert_eq!(
                checked(&checks[..1], b"a\nb\n"),
                Err(Unmet::Unchecked {
                    line: 2,
                    said: "b".to_owned()
                })
            );
            assert_eq!(
                checked(&checks, b"a\n"),
                Err(Unmet::NothingLeft {
                    check: 4,
                    wants: "b".to_owned()
                }),
                "an empty check holds of the end's blank line, and `b` finds nothing"
            );
            assert_eq!(
                checked(&checks[2..], b"x\nb\n"),
                Err(Unmet::Mismatch {
                    check: 4,
                    wants: "b".to_owned(),
                    line: 1,
                    said: "x".to_owned(),
                }),
                "a mismatch takes its check and its line both"
            );
        }

        /// Verifies: REQ-TEST-888. Technique: partition -- the names, the
        /// longest first, `%%` and an unknown name, words that need quoting.
        /// Oracle: littlecheck's `perform_substitution` and Python's
        /// `shlex.quote`.
        #[test]
        fn a_name_is_replaced_by_the_longest_that_begins_it_quoted_for_the_shell() {
            let names = [
                ("fish", "/b/aosh"),
                ("fish_test_helper", "/b/helper"),
                ("s", "/c/it's here.fish"),
            ];
            assert_eq!(
                substituted("%fish %s", &names),
                r#"/b/aosh '/c/it'"'"'s here.fish'"#
            );
            assert_eq!(substituted("%fish_test_helper", &names), "/b/helper");
            assert_eq!(
                substituted("%fishy", &names),
                "/b/aoshy",
                "the rest of the name follows"
            );
            assert_eq!(substituted("100%% %unknown", &names), "100% unknown");
            assert_eq!(
                substituted("a=%e", &[("e", "")]),
                "a=''",
                "an empty word is quoted"
            );
        }

        /// Verifies: REQ-TEST-888. Technique: boundary -- a byte that is
        /// no UTF-8. Oracle: Python's `backslashreplace`.
        #[test]
        fn a_byte_that_is_no_text_is_read_as_its_escape() {
            assert_eq!(decoded(b"a\xffb\xc3\xa9"), "a\\xffb\u{e9}");
        }
    }
}
