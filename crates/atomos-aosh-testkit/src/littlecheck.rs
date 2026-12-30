// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `tests/littlecheck.py`; its notation and its
//! matching written in Rust for the Shell's test kit, the regex crate's
//! expressions in place of Python's, and its refusals typed.
//!
//! The atomos Shell's checks -- fish's `tests/checks`, which the Shell keeps
//! as its oracle (roadmap M24.47) -- are written in littlecheck's notation,
//! fish's own, and this module reads them ([`Checks`]):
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
        .map_err(|error| Refused::Expression(error.clone()))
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
            Regex::new(expression.as_str()).map_err(|source| Refused::Invalid {
                line,
                expression: expression.as_str().to_owned(),
                source,
            })?;
            let _ = write!(pattern, "(?:{})", expression.as_str());
            rest = whole.end();
        }
        let literal = &text[rest..];
        if rest > 0 && literal.starts_with('}') {
            return Err(Refused::Ambiguous { line });
        }
        let _ = write!(pattern, r"(?:{})[\s\x1c-\x1f]*\z", regex::escape(literal));
        let pattern = Regex::new(&pattern).map_err(|source| Refused::Invalid {
            line,
            expression: text.to_owned(),
            source,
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
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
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
    #[error("its line {line}: `{expression}` is no regular expression the runner reads")]
    Invalid {
        /// The directive's line, from 1.
        line: usize,
        /// The expression, or the line where it is the whole line's.
        expression: String,
        /// What the `regex` crate says of it.
        #[source]
        source: regex::Error,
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
    #[error("the littlecheck module's own expression could not be built")]
    Expression(#[source] regex::Error),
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
    use super::{Checks, Refused, Unmet, checked, decoded, substituted};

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
