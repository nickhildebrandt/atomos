// SPDX-License-Identifier: Apache-2.0

//! A TAP 14 document (<https://testanything.org/tap-version-14-specification.html>)
//! read by its grammar, strictly: the version line, one plan, the test
//! points with their directives and escapes, each point's YAML diagnostic
//! block read as YAML 1.2, and `Bail out!` -- and no line of anything else.

use atomos_json::Value;

use crate::Breach;

/// One test point as TAP 14 reads it.
#[derive(Debug, Clone, PartialEq)]
pub struct Point {
    /// Whether it is `ok` rather than `not ok`.
    pub ok: bool,
    /// Its number, where it has one.
    pub number: Option<usize>,
    /// Its description, its escapes undone.
    pub description: String,
    /// Its directive, `SKIP` or `TODO` in capitals, and the reason.
    pub directive: Option<(String, String)>,
    /// Its YAML diagnostic block, read as YAML 1.2.
    pub block: Option<Value>,
}

/// A TAP 14 document as its grammar reads it.
#[derive(Debug, Default)]
pub struct Document {
    /// How many points its plan says.
    pub planned: usize,
    /// Its test points, in order.
    pub points: Vec<Point>,
    /// Why it bailed out, each time.
    pub bailed: Vec<String>,
}

/// `text` with TAP's escapes undone up to its first unescaped ` # `
/// (§"Escaping"), and what follows that.
fn unescaped(text: &str) -> (String, Option<&str>) {
    let mut out = String::new();
    let mut characters = text.char_indices().peekable();
    while let Some((at, character)) = characters.next() {
        match (character, characters.peek().map(|(_, next)| *next)) {
            ('\\', Some(next @ ('\\' | '#'))) => {
                out.push(next);
                characters.next();
            }
            ('#', _) if out.ends_with(' ') => {
                out.pop();
                return (out, Some(&text[at + 1..]));
            }
            (other, _) => out.push(other),
        }
    }
    (out, None)
}

/// `document` read by TAP 14's grammar (§"TAP14 Format"), strictly: the
/// version, one plan before or after every test point, the points
/// numbered in order and their YAML blocks, `Bail out!`, and no line
/// of anything else.
///
/// # Errors
///
/// The first line that breaks the grammar, said with its number; or a
/// plan the points do not meet.
pub fn read(document: &str) -> Result<Document, Breach> {
    let mut lines = document.lines().enumerate().peekable();
    if lines.next().map(|(_, line)| line) != Some("TAP version 14") {
        return Err(Breach("line 1: not TAP version 14".to_owned()));
    }
    let mut read = Document::default();
    let mut plan = None;
    while let Some((index, line)) = lines.next() {
        let at = format!("line {}", index + 1);
        if let Some(count) = line.strip_prefix("1..") {
            let count = count.split_once(" # ").map_or(count, |(count, _)| count);
            // Before every test point, or after all of them and last.
            if plan.is_some() || (!read.points.is_empty() && lines.peek().is_some()) {
                return Err(Breach(format!("{at}: a plan not at either end, or twice")));
            }
            plan = Some(
                count
                    .parse::<usize>()
                    .map_err(|_| Breach(format!("{at}: {line}")))?,
            );
            continue;
        }
        if let Some(why) = line.strip_prefix("Bail out!") {
            read.bailed.push(unescaped(why.trim_start()).0);
            continue;
        }
        let (ok, rest) = if let Some(rest) = line.strip_prefix("not ok") {
            (false, rest)
        } else if let Some(rest) = line.strip_prefix("ok") {
            (true, rest)
        } else {
            return Err(Breach(format!("{at}: no line of TAP's: {line:?}")));
        };
        // `( \d+)?( -)?( <description>)?`: the space before a number is
        // the number's, and none is there without one.
        let numbered = rest
            .strip_prefix(' ')
            .filter(|after| after.starts_with(|first: char| first.is_ascii_digit()));
        let (number, rest) = match numbered {
            Some(after) => {
                let digits = after.bytes().take_while(u8::is_ascii_digit).count();
                (after[..digits].parse::<usize>().ok(), &after[digits..])
            }
            None => (None, rest),
        };
        let rest = rest.strip_prefix(" -").unwrap_or(rest);
        let rest = rest.strip_prefix(' ').unwrap_or(rest);
        let (description, after) = unescaped(rest);
        let directive = after.map(|after| {
            let after = after.trim_start();
            let (word, why) = after.split_once(' ').unwrap_or((after, ""));
            (word.to_ascii_uppercase(), unescaped(why).0)
        });
        if let Some((word, _)) = &directive
            && !["SKIP", "TODO"].contains(&word.as_str())
        {
            return Err(Breach(format!("{at}: no directive of TAP's: {word}")));
        }
        if number.is_some_and(|number| number != read.points.len() + 1) {
            return Err(Breach(format!("{at}: numbered out of order")));
        }
        let block = if lines.peek().map(|(_, line)| *line) == Some("  ---") {
            lines.next();
            let mut yaml = Vec::new();
            loop {
                match lines.next() {
                    Some((_, "  ...")) => break,
                    Some((_, line)) => yaml.push(
                        line.strip_prefix("  ")
                            .ok_or_else(|| Breach(format!("{at}: a block's line not indented")))?,
                    ),
                    None => return Err(Breach(format!("{at}: a block never ended"))),
                }
            }
            Some(
                atomos_yaml::read::<Value>(&yaml.join("\n")).map_err(|error| {
                    Breach(format!("{at}: its block: {}", atomos_error::said(&error)))
                })?,
            )
        } else {
            None
        };
        read.points.push(Point {
            ok,
            number,
            description,
            directive,
            block,
        });
    }
    read.planned = plan.ok_or_else(|| Breach("no plan".to_owned()))?;
    if read.bailed.is_empty() && read.planned != read.points.len() {
        return Err(Breach(format!(
            "{} planned, {} said",
            read.planned,
            read.points.len()
        )));
    }
    Ok(read)
}

#[cfg(test)]
mod tests {
    use atomos_json::Value;

    use super::read;

    #[test]
    fn the_reader_takes_the_specification_s_examples_and_refuses_each_breach() {
        // The specification's example of a whole document, and of its
        // escapes (§"TAP14 Format", §"Escaping").
        let example = "TAP version 14\n1..4\nok 1 - Input file opened\n\
            not ok 2 - First line of the input valid\n  ---\n  message: 'First line invalid'\n  \
            severity: fail\n  data:\n    got: 'Flirble'\n    expect: 'Fnible'\n  ...\n\
            ok 3 - Read the rest of the file\n\
            not ok 4 - Summarized correctly # TODO Not written yet\n  ---\n  message: \"Can't \
            make summary yet\"\n  severity: todo\n  ...\n";
        let whole = read(example).expect("TAP");
        assert_eq!(whole.planned, 4);
        assert_eq!(
            whole
                .points
                .iter()
                .map(|point| point.ok)
                .collect::<Vec<_>>(),
            [true, false, true, false]
        );
        assert_eq!(
            whole.points[1]
                .block
                .as_ref()
                .map(|block| &block["data"]["got"]),
            Some(&Value::from("Flirble"))
        );
        assert_eq!(
            whole.points[3].directive,
            Some(("TODO".to_owned(), "Not written yet".to_owned()))
        );
        let examples = "TAP version 14\nok 1 - hello \\# \\\\ world # TODO escape \\# characters \
            with \\\\\nok 2 - must not be skipped test \\# SKIP\nok 3 - hello \\\\\\# todo\n1..3\n";
        let escaped = read(examples).expect("TAP");
        assert_eq!(escaped.points[0].description, "hello # \\ world");
        assert_eq!(
            escaped.points[0].directive,
            Some(("TODO".to_owned(), "escape # characters with \\".to_owned()))
        );
        assert_eq!(
            escaped.points[1].description,
            "must not be skipped test # SKIP"
        );
        assert_eq!(escaped.points[1].directive, None);
        assert_eq!(escaped.points[2].description, "hello \\# todo");
        // A point without a number, and a run that bailed out: fewer
        // points than planned, and why it stopped, its escapes undone.
        let bailed =
            read("TAP version 14\n1..3\nok - first\nBail out!  no \\# console\n").expect("TAP");
        assert_eq!(bailed.points[0].number, None);
        assert_eq!(bailed.points[0].description, "first");
        assert_eq!(bailed.bailed, ["no # console"]);
        for (what, breach) in [
            ("no version", "1..1\nok 1\n"),
            ("TAP 13", "TAP version 13\n1..1\nok 1\n"),
            ("no plan", "TAP version 14\nok 1\n"),
            ("two plans", "TAP version 14\n1..1\nok 1\n1..1\n"),
            ("a plan in between", "TAP version 14\nok 1\n1..2\nok 2\n"),
            ("fewer than planned", "TAP version 14\n1..2\nok 1\n"),
            ("out of order", "TAP version 14\n1..2\nok 2\nok 1\n"),
            (
                "an unended block",
                "TAP version 14\n1..1\nok 1\n  ---\n  a: 1\n",
            ),
            (
                "a block of no YAML",
                "TAP version 14\n1..1\nok 1\n  ---\n  a: [\n  ...\n",
            ),
            ("a line of nothing", "TAP version 14\n1..1\nok 1\nheld\n"),
            ("a plan of no number", "TAP version 14\n1..x\nok 1\n"),
            (
                "a block's line not indented",
                "TAP version 14\n1..1\nok 1\n  ---\na: 1\n  ...\n",
            ),
            (
                "a directive of nobody's",
                "TAP version 14\n1..1\nok 1 - a # HELD\n",
            ),
        ] {
            assert!(read(breach).is_err(), "{what} taken");
        }
    }
}
