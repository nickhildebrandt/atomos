// SPDX-License-Identifier: Apache-2.0

//! The Test Anything Protocol, 14
//! (<https://testanything.org/tap-version-14-specification.html>), read for
//! its test points -- and TAP 13 and the versionless TAP 12, which TAP 14
//! harnesses read as compatible.
//!
//! - **The version.** `TAP version 14` or `TAP version 13` on the first
//!   line; a document without the line is read as TAP 12, by the same
//!   grammar -- a YAML block after a point is read there too, as nothing
//!   else in TAP 12 begins with `  ---`. A version line of any other
//!   version is refused.
//! - **The plan**, `1..N` with an optional `# reason`: before every test
//!   point, or after all of them. A second plan is refused, and so is a
//!   point after a plan that ended the points before it. `1..0` without a
//!   point is a run that skipped everything: no cases, and whole.
//! - **A test point**: `ok` or `not ok`, an optional number, an optional
//!   ` -`, its description -- `\#` and `\\` its escapes -- and after an
//!   unescaped `#` that opens it or follows whitespace, a directive or a
//!   comment. The directive is `SKIP` or `TODO` in any case, a word of its
//!   own, followed by its end or whitespace and the reason: `# skipped` is
//!   no directive, as `skipped` is not the word `SKIP`. Anything else after
//!   the `#` -- node-tap's `# time=12ms` -- is a comment, read as no part
//!   of the description. A point numbered other than the next is refused.
//! - **Outcomes.** `SKIP` is skipped, `ok` or `not ok`, its message the
//!   reason. `not ok` with `TODO` is skipped, its message `todo: ` and the
//!   reason -- TAP counts a todo's failure as no failure -- and `ok` with
//!   `TODO` passed, said the same way. Otherwise `ok` is passed and `not
//!   ok` failed.
//! - **The YAML block** after a point, from `  ---` to `  ...` indented as
//!   the point, is read as YAML by atomos's one YAML reader: its `message`,
//!   else its `error` -- node:test writes a failure's text there -- is the
//!   case's message where the directive says none, and its `duration_ms`,
//!   node:test's, the case's duration. A block that never ends, a line of
//!   it not indented, and a block that is no YAML atomos reads, or whose
//!   fields are of other types, are refused.
//! - **Subtests.** A line indented by four spaces or a tab -- a subtest's
//!   own points, plan and blocks, and the `# Subtest:` comment before them
//!   -- belongs to the subtest whose summary point follows, and is passed
//!   over: only the top-level points are cases, a subtest's verdict being
//!   its summary point's.
//! - **`Bail out!`**, in any case, ends the run: its reason says why the
//!   run is incomplete, and every line after it is passed over.
//! - **Everything else** -- comments, blank lines, pragmas, and lines of
//!   nothing TAP has -- is passed over, but under `pragma +strict`, where a
//!   line of nothing TAP has is refused, as TAP 14 makes such a line a
//!   failure in strict mode; `pragma -strict` lifts it again.
//!
//! A case's name is its description, else its number. A run is incomplete
//! where it bailed out, where it has no plan, and where its plan says
//! another count of tests than its points. Lines end in `\n`, or `\r\n`.

use serde::Deserialize;

use crate::{Case, Error, Format, Outcome, Report, abridged, added, milliseconds};

/// The words of the version line before its version.
const VERSION: &str = "TAP version ";

/// The line that begins a YAML block, and the one that ends it, as they
/// stand after a top-level point.
const BLOCK: (&str, &str) = ("  ---", "  ...");

/// The words that bail out, in any case.
const BAIL_OUT: &str = "bail out!";

/// What a test point's YAML block says that the reader takes.
#[derive(Debug, Deserialize)]
struct Diagnostics {
    /// What the point says of itself: TAP 14's own key.
    message: Option<String>,
    /// node:test's key for a failure's text.
    error: Option<String>,
    /// How long the point took, in milliseconds: node:test's key.
    duration_ms: Option<f64>,
}

/// A plan as the reader met it.
#[derive(Debug, Clone, Copy)]
struct Plan {
    /// The tests it says.
    count: usize,
    /// Whether it came after a test point, and so ended them.
    last: bool,
}

/// The TAP report `document`, read.
///
/// # Errors
///
/// [`Error`]: what the crate refuses of every report; a version other
/// than 13 or 14; a second plan, a point after a plan that ended the
/// points, a point numbered out of order; a YAML block unended,
/// unindented or not read; under `pragma +strict`, a line of nothing
/// TAP has.
pub fn read(document: &str) -> Result<Report, Error> {
    let document = crate::checked(document)?;
    let mut lines = document
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .zip(1..)
        .peekable();
    if let Some((first, _)) = lines.peek()
        && let Some(version) = first.strip_prefix(VERSION)
    {
        if !matches!(version.trim_end(), "13" | "14") {
            return Err(Error::Version {
                found: abridged(version),
            });
        }
        lines.next();
    }
    let mut cases = Vec::new();
    let mut plan: Option<Plan> = None;
    let mut strict = false;
    let mut bailed = None;
    while let Some((text, line)) = lines.next() {
        if text.starts_with("    ") || text.starts_with('\t') {
            continue;
        }
        let trimmed = text.trim();
        if trimmed.is_empty() || text.trim_start().starts_with('#') {
            continue;
        }
        if let Some(planned) = planned(text) {
            if plan.is_some() {
                return Err(Error::Plans { line });
            }
            plan = Some(Plan {
                count: match planned {
                    Number::Counted(count) => count,
                    Number::Beyond => return Err(Error::Plan { line }),
                },
                last: !cases.is_empty(),
            });
            continue;
        }
        if text
            .get(..BAIL_OUT.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(BAIL_OUT))
        {
            bailed = Some(unescaped(text[BAIL_OUT.len()..].trim()));
            break;
        }
        if let Some(pragma) = text.strip_prefix("pragma ") {
            match pragma.trim() {
                "+strict" => strict = true,
                "-strict" => strict = false,
                _ => {}
            }
            continue;
        }
        let Some(point) = point(text) else {
            if strict {
                return Err(Error::Strict { line });
            }
            continue;
        };
        if plan.is_some_and(|plan| plan.last) {
            return Err(Error::Interrupted { line });
        }
        let next = cases.len() + 1;
        if point
            .number
            .is_some_and(|number| number != Number::Counted(next))
        {
            return Err(Error::Order {
                line,
                expected: next,
            });
        }
        let diagnostics = match lines.peek() {
            Some((following, _)) if following.trim_end() == BLOCK.0 => {
                lines.next();
                diagnostics(&mut lines, line + 1)?
            }
            _ => None,
        };
        let case = point.case(next, diagnostics)?;
        added(&mut cases, case)?;
    }
    Ok(Report {
        format: Format::Tap,
        incomplete: incomplete(bailed, plan, cases.len()),
        cases,
    })
}

/// Why a run is incomplete that bailed out for `bailed`, where it did,
/// planned `plan` and said `said` test points; none for a whole one.
fn incomplete(bailed: Option<String>, plan: Option<Plan>, said: usize) -> Option<String> {
    match (bailed, plan) {
        (Some(why), _) if why.is_empty() => Some("the run bailed out".to_owned()),
        (Some(why), _) => Some(format!("the run bailed out: {why}")),
        (None, None) => Some("the report has no plan".to_owned()),
        (None, Some(plan)) if plan.count != said => Some(format!(
            "the plan says {} tests, and the report says {said}",
            plan.count
        )),
        (None, Some(_)) => None,
    }
}

/// The count the plan `text` says, where `text` is a plan: `1..`, digits,
/// and nothing after them but whitespace and a `#` with its reason.
fn planned(text: &str) -> Option<Number> {
    let rest = text.strip_prefix("1..")?;
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    let after = rest[digits..].trim_start();
    if digits == 0 || !(after.is_empty() || after.starts_with('#')) {
        return None;
    }
    Some(Number::of(&rest[..digits]))
}

/// A number a line writes: one counted, or one beyond counting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Number {
    /// One counted.
    Counted(usize),
    /// One beyond counting.
    Beyond,
}

impl Number {
    /// The number the decimal digits `digits` write.
    fn of(digits: &str) -> Self {
        digits.parse().map_or(Self::Beyond, Self::Counted)
    }
}

/// A test point as its line says it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Point {
    /// Whether it is `ok`.
    ok: bool,
    /// Its number, where it has one.
    number: Option<Number>,
    /// Its description, its escapes undone and its ends trimmed.
    description: String,
    /// Its directive: whether it is `TODO` rather than `SKIP`, and the
    /// reason.
    directive: Option<(bool, String)>,
}

impl Point {
    /// The case the point is, the `position`th of its report, with what
    /// its block says, where it has one.
    fn case(
        self,
        position: usize,
        diagnostics: Option<(Diagnostics, usize)>,
    ) -> Result<Case, Error> {
        let mut duration = None;
        let mut said = String::new();
        if let Some((diagnostics, line)) = diagnostics {
            if let Some(milliseconds_taken) = diagnostics.duration_ms {
                duration = Some(milliseconds(milliseconds_taken).ok_or(Error::Duration { line })?);
            }
            said = [diagnostics.message, diagnostics.error]
                .into_iter()
                .flatten()
                .find(|said| !said.is_empty())
                .unwrap_or_default();
        }
        let (outcome, message) = match (self.ok, self.directive) {
            (_, Some((false, reason))) => (Outcome::Skipped, reason),
            (ok, Some((true, reason))) => {
                let message = if reason.is_empty() {
                    "todo".to_owned()
                } else {
                    format!("todo: {reason}")
                };
                let outcome = if ok {
                    Outcome::Passed
                } else {
                    Outcome::Skipped
                };
                (outcome, message)
            }
            (true, None) => (Outcome::Passed, said),
            (false, None) => (Outcome::Failed, said),
        };
        let name = if self.description.is_empty() {
            position.to_string()
        } else {
            self.description
        };
        Ok(Case {
            name,
            outcome,
            message,
            duration,
        })
    }
}

/// The test point `text` is, where it is one.
fn point(text: &str) -> Option<Point> {
    let (ok, rest) = match text.strip_prefix("not ok") {
        Some(rest) => (false, rest),
        None => (true, text.strip_prefix("ok")?),
    };
    if !(rest.is_empty() || rest.starts_with(' ')) {
        return None;
    }
    let rest = rest.trim_start();
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    let (number, rest) = if digits > 0
        && rest[digits..]
            .chars()
            .next()
            .is_none_or(char::is_whitespace)
    {
        (Some(Number::of(&rest[..digits])), &rest[digits..])
    } else {
        (None, rest)
    };
    let rest = rest.trim_start();
    let rest = match rest.strip_prefix('-') {
        Some(after) if after.chars().next().is_none_or(char::is_whitespace) => after,
        _ => rest,
    };
    let (description, after) = described(rest);
    let directive = after.and_then(directive);
    Some(Point {
        ok,
        number,
        description,
        directive,
    })
}

/// The description `text` begins with, its escapes undone and its ends
/// trimmed, and what follows the unescaped `#` that ends it -- one that
/// opens the text or follows whitespace -- where one does.
fn described(text: &str) -> (String, Option<&str>) {
    let mut out = String::new();
    let mut characters = text.char_indices().peekable();
    while let Some((at, character)) = characters.next() {
        match (character, characters.peek().map(|(_, next)| *next)) {
            ('\\', Some(next @ ('\\' | '#'))) => {
                out.push(next);
                characters.next();
            }
            ('#', _)
                if text[..at]
                    .chars()
                    .next_back()
                    .is_none_or(char::is_whitespace) =>
            {
                return (out.trim().to_owned(), Some(&text[at + 1..]));
            }
            (other, _) => out.push(other),
        }
    }
    (out.trim().to_owned(), None)
}

/// The directive `text`, what follows a point's `#`, says: whether it is
/// `TODO` rather than `SKIP`, and its reason; none for a comment.
fn directive(text: &str) -> Option<(bool, String)> {
    let text = text.trim_start();
    let word = text.split(char::is_whitespace).next().unwrap_or_default();
    let todo = if word.eq_ignore_ascii_case("todo") {
        true
    } else if word.eq_ignore_ascii_case("skip") {
        false
    } else {
        return None;
    };
    Some((todo, unescaped(text[word.len()..].trim())))
}

/// `text` with TAP's escapes, `\\` and `\#`, undone.
fn unescaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut characters = text.chars().peekable();
    while let Some(character) = characters.next() {
        match (character, characters.peek()) {
            ('\\', Some(&next @ ('\\' | '#'))) => {
                out.push(next);
                characters.next();
            }
            (other, _) => out.push(other),
        }
    }
    out
}

/// What the YAML block whose `---` is line `begins` says, its lines taken
/// from `lines` up to its `...`; none for a block of nothing.
fn diagnostics<'a>(
    lines: &mut impl Iterator<Item = (&'a str, usize)>,
    begins: usize,
) -> Result<Option<(Diagnostics, usize)>, Error> {
    let mut yaml = Vec::new();
    loop {
        match lines.next() {
            None => return Err(Error::Unended { line: begins }),
            Some((text, _)) if text.trim_end() == BLOCK.1 => break,
            Some((text, _)) if text.trim().is_empty() => yaml.push(""),
            Some((text, line)) => {
                yaml.push(text.strip_prefix("  ").ok_or(Error::Unindented { line })?);
            }
        }
    }
    if yaml.iter().all(|text| text.trim().is_empty()) {
        return Ok(None);
    }
    let text = yaml.join("\n");
    let diagnostics = atomos_yaml::read::<Diagnostics>(&text).map_err(|source| Error::Block {
        line: begins,
        source,
    })?;
    Ok(Some((diagnostics, begins)))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Number, described, directive, planned, point, read, unescaped};
    use crate::{Case, Error, Format, MOST_CASES, Outcome, Report};

    /// A case of `name`, `outcome` and `message`, of no duration.
    fn case(name: &str, outcome: Outcome, message: &str) -> Case {
        Case {
            name: name.to_owned(),
            outcome,
            message: message.to_owned(),
            duration: None,
        }
    }

    /// The cases of `document`, and why its run is incomplete.
    fn cases(document: &str) -> (Vec<Case>, Option<String>) {
        let Report {
            format,
            cases,
            incomplete,
        } = read(document).expect("TAP");
        assert_eq!(format, Format::Tap);
        (cases, incomplete)
    }

    /// Verifies: decision 0277 §5 (a TAP point's outcome is its verdict
    /// and directive). Technique: decision-table. Oracle: specification
    /// (TAP 14, "Directives": a todo's failure is no failure).
    #[test]
    fn every_verdict_and_directive_has_its_outcome() {
        let (read, incomplete) = cases(
            "TAP version 14\n1..9\nok 1 - held\nnot ok 2 - broke\nok 3 - a # SKIP no network\n\
             not ok 4 - b # skip\nnot ok 5 - c # TODO not yet\nok 6 - d # todo\n\
             not ok 7 - e # Skipped too\nok 8 # SKIP\nnot ok 9 - f #TODO glued\n",
        );
        assert_eq!(
            read,
            [
                case("held", Outcome::Passed, ""),
                case("broke", Outcome::Failed, ""),
                case("a", Outcome::Skipped, "no network"),
                case("b", Outcome::Skipped, ""),
                case("c", Outcome::Skipped, "todo: not yet"),
                case("d", Outcome::Passed, "todo"),
                case("e", Outcome::Failed, ""),
                case("8", Outcome::Skipped, ""),
                case("f", Outcome::Skipped, "todo: glued"),
            ]
        );
        assert_eq!(incomplete, None);
    }

    /// Verifies: decision 0277 §5 (a directive is SKIP or TODO, a word of
    /// its own). Technique: partition. Oracle: specification (TAP 14,
    /// "Directives", in any case).
    #[test]
    fn a_directive_is_skip_or_todo_as_a_word_of_its_own() {
        for (text, read) in [
            (" SKIP", Some((false, ""))),
            ("skip  why \\# not", Some((false, "why # not"))),
            ("Todo\tlater", Some((true, "later"))),
            ("TODO", Some((true, ""))),
            ("skipped", None),
            ("todos later", None),
            ("time=12ms", None),
            ("", None),
            (" ", None),
        ] {
            assert_eq!(
                directive(text),
                read.map(|(todo, reason)| (todo, reason.to_owned())),
                "{text:?}"
            );
        }
    }

    /// Verifies: decision 0277 §5 (a description ends where its
    /// directive or comment begins). Technique: syntax. Oracle:
    /// specification (TAP 14, "Escaping").
    #[test]
    fn a_description_ends_at_an_unescaped_hash_after_whitespace() {
        for (text, description, after) in [
            ("plain", "plain", None),
            ("issue#12 fixed", "issue#12 fixed", None),
            ("a \\# b # SKIP", "a # b", Some(" SKIP")),
            ("a \\\\# b", "a \\# b", None),
            ("a \\\\ # b", "a \\", Some(" b")),
            ("# TODO", "", Some(" TODO")),
            ("a\t# x", "a", Some(" x")),
            ("back\\slash", "back\\slash", None),
            ("end \\", "end \\", None),
        ] {
            assert_eq!(described(text), (description.to_owned(), after), "{text:?}");
        }
        assert_eq!(unescaped("\\\\\\#\\n"), "\\#\\n");
    }

    /// Verifies: decision 0277 §5 (a test point by TAP's grammar).
    /// Technique: syntax. Oracle: specification (TAP 14, "Test Lines").
    #[test]
    fn a_test_point_is_read_by_its_grammar() {
        let read = |text: &str| {
            point(text).map(|point| (point.ok, point.number, point.description, point.directive))
        };
        assert_eq!(read("ok"), Some((true, None, String::new(), None)));
        assert_eq!(read("not ok"), Some((false, None, String::new(), None)));
        assert_eq!(
            read("ok 3"),
            Some((true, Some(Number::Counted(3)), String::new(), None))
        );
        assert_eq!(
            read("ok 3 - three"),
            Some((true, Some(Number::Counted(3)), "three".to_owned(), None))
        );
        assert_eq!(read("ok - x"), Some((true, None, "x".to_owned(), None)));
        assert_eq!(
            read("ok -5 below"),
            Some((true, None, "-5 below".to_owned(), None))
        );
        assert_eq!(read("ok 3x"), Some((true, None, "3x".to_owned(), None)));
        assert_eq!(
            read("ok 2 -"),
            Some((true, Some(Number::Counted(2)), String::new(), None))
        );
        assert_eq!(
            read("ok 99999999999999999999999 - big"),
            Some((true, Some(Number::Beyond), "big".to_owned(), None))
        );
        for none in ["okay", "not okay", "nok", " ok 1", "OK 1", "ok-1"] {
            assert_eq!(read(none), None, "{none:?}");
        }
    }

    /// Verifies: decision 0277 §5 (a plan before or after the points says
    /// whether the run is whole). Technique: partition. Oracle:
    /// specification (TAP 14, "The Plan").
    #[test]
    fn the_plan_says_whether_the_run_is_whole() {
        for (document, incomplete) in [
            ("1..2\nok\nok\n", None),
            ("ok\nok\n1..2\n# done\n\n", None),
            ("1..2 # two\nok\nok\n", None),
            ("1..0 # SKIP no database\n", None),
            ("1..0\n", None),
            ("TAP version 14\n", Some("the report has no plan")),
            ("ok\n", Some("the report has no plan")),
            (
                "1..3\nok\nok\n",
                Some("the plan says 3 tests, and the report says 2"),
            ),
            (
                "1..0\nok\n",
                Some("the plan says 0 tests, and the report says 1"),
            ),
            ("1..x\nok\n", Some("the report has no plan")),
        ] {
            assert_eq!(cases(document).1.as_deref(), incomplete, "{document:?}");
        }
        assert_eq!(planned("1..4"), Some(Number::Counted(4)));
        assert_eq!(planned("1..4  # why"), Some(Number::Counted(4)));
        assert_eq!(planned("1..99999999999999999999999"), Some(Number::Beyond));
        for none in ["1..", "1..4x", "2..4", "1..-1", " 1..4"] {
            assert_eq!(planned(none), None, "{none:?}");
        }
    }

    /// Verifies: decision 0277 §5 (`Bail out!` ends the run, incomplete,
    /// with its reason). Technique: partition. Oracle: specification (TAP
    /// 14, "Bail out!").
    #[test]
    fn a_bail_out_ends_the_run_with_its_reason() {
        let (read, incomplete) =
            cases("TAP version 14\n1..3\nok 1\nBail out!  no \\# console\nnot ok 2\nnonsense\n");
        assert_eq!(read, [case("1", Outcome::Passed, "")]);
        assert_eq!(
            incomplete.as_deref(),
            Some("the run bailed out: no # console")
        );
        assert_eq!(
            cases("1..1\nBAIL OUT!\n").1.as_deref(),
            Some("the run bailed out")
        );
        assert_eq!(cases("bail out!").1.as_deref(), Some("the run bailed out"));
    }

    /// Verifies: decision 0277 §5 (a subtest's lines are its summary
    /// point's, never top-level cases). Technique: partition. Oracle:
    /// specification (TAP 14, "Subtests").
    #[test]
    fn a_subtest_s_lines_are_not_cases_of_their_own() {
        let (read, incomplete) = cases(
            "TAP version 14\n1..2\n# Subtest: outer\n    # Subtest: inner\n        ok 1 - deep\n\
             \x20       1..1\n    ok 1 - inner\n    not ok 2 - broke\n      ---\n      message: x\n\
             \x20     ...\n    1..2\nnot ok 1 - outer\n\tok 1 - tabbed\nok 2 - after\n",
        );
        assert_eq!(
            read,
            [
                case("outer", Outcome::Failed, ""),
                case("after", Outcome::Passed, ""),
            ]
        );
        assert_eq!(incomplete, None);
    }

    /// Verifies: decision 0277 §5 (a point's YAML block says its message
    /// and duration). Technique: partition. Oracle: specification (TAP 14,
    /// "YAML Diagnostics"; node:test's `duration_ms` and `error`).
    #[test]
    fn a_yaml_block_says_the_message_and_duration() {
        let (read, _) = cases(
            "TAP version 13\n1..5\nnot ok 1 - spec\n  ---\n  message: 'First line invalid'\n  \
             severity: fail\n  data:\n    got: yes\n  ...\nnot ok 2 - node\n  ---\n  \
             duration_ms: 1.5\n  type: 'test'\n  error: |-\n    Expected 1\n    to be 2\n  \
             code: 'ERR_TEST_FAILURE'\n  ...\nok 3 - empty block\n  ---\n\n  ...\n\
             not ok 4 - skipped # SKIP why\n  ---\n  message: ignored\n  duration_ms: 2\n  ...\r\n\
             ok 5 - crlf\r\n  ---\r\n  duration_ms: 0\r\n  ...\r\n",
        );
        assert_eq!(
            read,
            [
                case("spec", Outcome::Failed, "First line invalid"),
                Case {
                    duration: Some(Duration::from_micros(1500)),
                    ..case("node", Outcome::Failed, "Expected 1\nto be 2")
                },
                case("empty block", Outcome::Passed, ""),
                Case {
                    duration: Some(Duration::from_millis(2)),
                    ..case("skipped", Outcome::Skipped, "why")
                },
                Case {
                    duration: Some(Duration::ZERO),
                    ..case("crlf", Outcome::Passed, "")
                },
            ]
        );
    }

    /// Verifies: decision 0277 §5 (a block that is not read refuses the
    /// report, naming its line). Technique: partition. Oracle:
    /// specification (TAP 14, "YAML Diagnostics").
    #[test]
    fn a_block_unended_unindented_or_unread_is_refused() {
        for (document, said) in [
            (
                "1..1\nok 1\n  ---\n  a: 1\n",
                "the TAP report's YAML block that begins at line 3 never ends",
            ),
            (
                "1..1\nok 1\n  ---\na: 1\n  ...\n",
                "line 4 of the TAP report is in a YAML block and not indented as the block",
            ),
            (
                "1..1\nok 1\n  ---\n  a: [\n  ...\n",
                "the TAP report's YAML block that begins at line 3 is not read",
            ),
            (
                "1..1\nok 1\n  ---\n  message: [1]\n  ...\n",
                "the TAP report's YAML block that begins at line 3 is not read",
            ),
            (
                "1..1\nok 1\n  ---\n  - a\n  ...\n",
                "the TAP report's YAML block that begins at line 3 is not read",
            ),
            (
                "1..1\nok 1\n  ---\n  duration_ms: -1\n  ...\n",
                "the TAP report's YAML block that begins at line 3 says a `duration_ms` that is \
                 no duration",
            ),
        ] {
            let error = read(document).expect_err(document);
            assert_eq!(error.to_string(), said, "{document:?}");
            if said.ends_with("not read") {
                assert!(std::error::Error::source(&error).is_some(), "{document:?}");
            }
        }
    }

    /// Verifies: decision 0277 §5 (what breaks the order of a TAP
    /// document is refused at its line). Technique: partition. Oracle:
    /// specification (TAP 14, "The Plan", "Test Lines").
    #[test]
    fn a_plan_or_point_out_of_place_is_refused_at_its_line() {
        for (document, said) in [
            (
                "1..1\nok 1\n1..1\n",
                "line 3 of the TAP report is a second plan",
            ),
            (
                "ok 1\n1..2\nok 2\n",
                "line 3 of the TAP report is a test point after the plan that ended the points",
            ),
            (
                "1..2\nok 2\nok 1\n",
                "line 2 of the TAP report numbers its test point other than 1, the next",
            ),
            (
                "1..2\nok\nok 1\n",
                "line 3 of the TAP report numbers its test point other than 2, the next",
            ),
            (
                "ok 99999999999999999999999\n",
                "line 1 of the TAP report numbers its test point other than 1, the next",
            ),
            (
                "1..99999999999999999999999\n",
                "line 1 of the TAP report plans more tests than can be counted",
            ),
            (
                "TAP version 15\n1..0\n",
                "the TAP report says it is `TAP version 15`, and versions 13 and 14 are read",
            ),
            (
                "TAP version 12\n1..0\n",
                "the TAP report says it is `TAP version 12`, and versions 13 and 14 are read",
            ),
        ] {
            assert_eq!(read(document).expect_err(document).to_string(), said);
        }
    }

    /// Verifies: decision 0277 §5 (lines of nothing TAP has are passed
    /// over, but under strict mode). Technique: state-transition. Oracle:
    /// specification (TAP 14, "Pragmas" and "Anything else").
    #[test]
    fn strict_mode_refuses_what_is_otherwise_passed_over() {
        let (read_cases, incomplete) =
            cases("TAP version 14\nnonsense\n  ---\n1..1\npragma +unknown\nok 1 - a\n  # note\n");
        assert_eq!(read_cases, [case("a", Outcome::Passed, "")]);
        assert_eq!(incomplete, None);
        let error = read("TAP version 14\npragma +strict\n1..1\n# fine\n\nok 1\nnonsense\n")
            .expect_err("strict");
        assert_eq!(
            error.to_string(),
            "line 7 of the TAP report is no line of TAP's, and `pragma +strict` holds"
        );
        assert!(
            read("pragma +strict\npragma -strict\n1..1\nok\nnonsense\n").is_ok(),
            "lifted"
        );
        assert!(matches!(
            read("pragma +strict\nTAP version 14\n"),
            Err(Error::Strict { line: 2 })
        ));
    }

    /// Verifies: decision 0277 §5 (a report holds at most its bound of
    /// cases, and is text). Technique: boundary. Oracle: specification
    /// ([`MOST_CASES`]).
    #[test]
    fn a_report_of_more_points_than_its_bound_is_refused() {
        assert_eq!(cases(&"ok\n".repeat(MOST_CASES)).0.len(), MOST_CASES);
        assert!(matches!(
            read(&"ok\n".repeat(MOST_CASES + 1)),
            Err(Error::Crowded { limit: MOST_CASES })
        ));
        assert!(matches!(read(""), Err(Error::Empty)));
        assert!(matches!(read("\u{feff}\n"), Err(Error::Empty)));
        assert_eq!(cases("\u{feff}ok\n").0, [case("1", Outcome::Passed, "")]);
    }
}
