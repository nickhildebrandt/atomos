// SPDX-License-Identifier: MIT OR Apache-2.0

//! A transcript as a terminal showed it to the person who ran it: the
//! documentation's notation, read once, and its one rendering for readers
//! (CONTRIBUTING.md §8, decision 0087 as amended 2026-12-28 and
//! 2026-12-29).
//!
//! A transcript is written in trycmd's notation, which the tests hold to
//! what each command printed (`atomos_testkit::transcript`, decision 0072):
//! [`PROMPT`] before each command; [`STATUS`] and its status on the line
//! after a command that does not succeed; then what it prints, standard
//! error included, every line whole and in order, [`LINES_LEFT_OUT`] on a
//! line of its own for lines left out and [`FIELD`] for one field of a line
//! that moves with every run. The source of a page keeps that notation, so
//! that its tests can hold it; nobody reads it there. What a reader is shown
//! is [`rendered`]: what the terminal showed, without the notation -- on
//! every page built for a person, the manual's, a finding's and the
//! website's terminals alike.
//!
//! - **The command line** as it is written.
//! - **The status line** is left out where the command's output, as the
//!   page shows it, says it failed, by an error line ([`ERROR`]); where
//!   nothing the page shows says so -- a write to a full disk that ends in
//!   silence, or an error among lines the page leaves out -- the output
//!   ends with `(exit status <n>)`, or `(failed)` where the page holds no
//!   number ([`is_status_said`]): the reader learns that the run failed
//!   either way.
//! - **A step's time** (`[1/6] Read configuration ... 0.4 s`) is left
//!   out, said or left open (as `[..] s`, or as the one [`FIELD`] at the
//!   step's end that a test writes of a time, CONTRIBUTING.md §8 as
//!   amended 2026-12-29): it is one run's on one machine, and no test
//!   holds it; a step's `failed after <time>` is `failed`, and its
//!   `no answer after <time>` is `no answer`.
//! - **Any other field** is shown as an ellipsis; one with two spaces or
//!   more after it keeps its column, so that a table or a box's side stays
//!   where the page aligned it.
//! - **A line of [`LINES_LEFT_OUT`]** is shown as an ellipsis at the
//!   line's indentation, where the lines it stands for stood; a command
//!   whose whole output is left out is shown as the command alone, as the
//!   page says nothing of what it prints.
//!
//! A box is written in the source as the program draws it, every border in
//! full: the rendering draws no frame of its own.

/// What a line of a transcript begins with where it is a command typed.
pub const PROMPT: &str = "$ ";

/// What the line after a command begins with where the command does not
/// succeed: `? failed`, any status but success, or `? <n>`, that status.
pub const STATUS: &str = "? ";

/// A line of its own that stands for any number of lines.
pub const LINES_LEFT_OUT: &str = "...";

/// What stands for one field of a line.
pub const FIELD: &str = "[..]";

/// What a reader is shown where the source leaves something out.
pub const ELLIPSIS: &str = "\u{2026}";

/// What an error line of a command's output begins with, before its `:`
/// or its `[<identifier>]` (CONTRIBUTING §6b): the line that says a run
/// failed.
pub const ERROR: &str = "error";

/// The mark before a step that ended.
const DONE: &str = "\u{2713}";

/// What a step's line says before `after` and its time where the step
/// did not end done (`atomos_output::StepOutcome`): it could not do its
/// work, or it got no answer it could use.
const ENDED_AFTER: [&str; 2] = [" failed", " no answer"];

/// What the output of a command that fails ends with where nothing the
/// page shows says so and the source holds no number.
const FAILED: &str = "(failed)";

/// What the output of a command that exits with a status ends with, before
/// the status and [`EXIT_STATUS_END`], where nothing the page shows says
/// it failed.
const EXIT_STATUS: &str = "(exit status ";

/// What ends the line [`EXIT_STATUS`] begins.
const EXIT_STATUS_END: &str = ")";

/// The status a transcript says a command exits with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// No [`STATUS`] line: it succeeds.
    Succeeds,
    /// `? failed`, or a status that is no number: any status but success.
    Fails,
    /// `? <n>`: that status.
    Exits(i32),
}

/// One command of a transcript, as its source says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command<'a> {
    /// What is typed after [`PROMPT`].
    pub typed: &'a str,
    /// The status it exits with.
    pub status: Status,
    /// What it prints, a line each, as the source shows it.
    pub output: Vec<&'a str>,
}

impl Command<'_> {
    /// Whether its output says it failed: an error line among it.
    #[must_use]
    pub fn says_it_failed(&self) -> bool {
        self.output.iter().any(|line| {
            line.strip_prefix(ERROR)
                .is_some_and(|rest| rest.starts_with([':', '[']))
        })
    }

    /// Whether the source leaves its whole output out: nothing but lines
    /// of [`LINES_LEFT_OUT`].
    #[must_use]
    pub fn output_left_out(&self) -> bool {
        !self.output.is_empty() && self.output.iter().all(|line| is_left_out(line))
    }
}

/// A transcript as its source says it: what stands before its first
/// command, which is no command's, and its commands in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transcript<'a> {
    /// The lines before the first [`PROMPT`].
    pub before: Vec<&'a str>,
    /// Its commands.
    pub commands: Vec<Command<'a>>,
}

impl<'a> Transcript<'a> {
    /// The transcript `text` says: a command at each line that begins with
    /// [`PROMPT`], its status at a [`STATUS`] line right after it, and every
    /// other line what the command before it prints.
    #[must_use]
    pub fn read(text: &'a str) -> Self {
        let mut transcript = Transcript {
            before: Vec::new(),
            commands: Vec::new(),
        };
        for line in text.lines() {
            if let Some(typed) = line.strip_prefix(PROMPT) {
                transcript.commands.push(Command {
                    typed,
                    status: Status::Succeeds,
                    output: Vec::new(),
                });
                continue;
            }
            let Some(command) = transcript.commands.last_mut() else {
                transcript.before.push(line);
                continue;
            };
            if command.output.is_empty()
                && command.status == Status::Succeeds
                && let Some(status) = line.strip_prefix(STATUS)
            {
                command.status = status.trim().parse().map_or(Status::Fails, Status::Exits);
                continue;
            }
            command.output.push(line);
        }
        transcript
    }

    /// The transcript as its reader is shown it, a line each, each line
    /// ending in a line feed.
    #[must_use]
    pub fn rendered(&self) -> String {
        let mut shown: Vec<String> = self.before.iter().map(|line| line_shown(line)).collect();
        for command in &self.commands {
            shown.push(format!("{PROMPT}{}", command.typed.trim_end()));
            if !command.output_left_out() {
                shown.extend(command.output.iter().map(|line| line_shown(line)));
            }
            if command.says_it_failed() {
                continue;
            }
            match command.status {
                Status::Succeeds | Status::Exits(0) => {}
                Status::Fails => shown.push(FAILED.to_owned()),
                Status::Exits(status) => {
                    shown.push(format!("{EXIT_STATUS}{status}{EXIT_STATUS_END}"));
                }
            }
        }
        if shown.is_empty() {
            return String::new();
        }
        let mut text = shown.join("\n");
        text.push('\n');
        text
    }
}

/// The transcript `text`, in the notation its tests hold, as its reader is
/// shown it: see the module's rules.
#[must_use]
pub fn rendered(text: &str) -> String {
    Transcript::read(text).rendered()
}

/// Whether `line` is a line of [`LINES_LEFT_OUT`] alone, white space
/// around it.
#[must_use]
pub fn is_left_out(line: &str) -> bool {
    line.trim() == LINES_LEFT_OUT
}

/// Whether `line`, a line of a [`rendered`] transcript, is one the
/// rendering writes at the end of a command's output to say its status,
/// where nothing the page shows says that it failed: `(failed)`, or
/// `(exit status <n>)` of a status other than 0. Judged by the line's text
/// alone: a line a command printed in these words reads as one too.
#[must_use]
pub fn is_status_said(line: &str) -> bool {
    line == FAILED
        || line
            .strip_prefix(EXIT_STATUS)
            .and_then(|rest| rest.strip_suffix(EXIT_STATUS_END))
            .and_then(|status| status.parse::<i32>().ok())
            .is_some_and(|status| status != 0)
}

/// `line` with the time it ends in -- a step's `0.4 s` or `3 min 07 s`,
/// `failed after 0.4 s` -- and the gap before it as one [`FIELD`] after one
/// space: how a test that holds a program's output to its transcript or
/// golden copy writes a time that moves with every run, and a gap as wide as
/// the rest of the line is short -- a directory of the test's own is longer
/// on one machine than on another. Any other line as it is.
#[must_use]
pub fn time_as_field(line: &str) -> String {
    match timed(line) {
        Some(before) => format!("{} {FIELD} s", before.trim_end()),
        None => line.to_owned(),
    }
}

/// One line of a command's output as its reader is shown it.
fn line_shown(line: &str) -> String {
    if is_left_out(line) {
        let indentation = &line[..line.len() - line.trim_start().len()];
        return format!("{indentation}{ELLIPSIS}");
    }
    let line = line.trim_end();
    let line = untimed(line).unwrap_or(line);
    let mut shown = String::with_capacity(line.len());
    let mut rest = line;
    while let Some((before, after)) = rest.split_once(FIELD) {
        shown.push_str(before);
        shown.push_str(ELLIPSIS);
        // A field before a column's gap keeps the column: the ellipsis is
        // one character where the field is four.
        if after.starts_with("  ") {
            shown.push_str(&" ".repeat(FIELD.len() - 1));
        }
        rest = after;
    }
    shown.push_str(rest);
    shown.truncate(shown.trim_end().len());
    shown
}

/// `line` without its time where it is a step's line that ends in one:
/// the time left out, and `failed after <time>` and `no answer after
/// <time>` said as `failed` and `no answer` ([`ENDED_AFTER`]).
fn untimed(line: &str) -> Option<&str> {
    if !is_step(line) {
        return None;
    }
    let before = timed(line)?.trim_end();
    Some(
        before
            .strip_suffix(" after")
            .filter(|ended| ENDED_AFTER.iter().any(|ending| ended.ends_with(ending)))
            .unwrap_or(before),
    )
}

/// Whether `line` is a step's: its place, `[3/6]` or `[ 3/12]` or `[3]`,
/// indented, after the mark of a step that ended or none, and a space.
fn is_step(line: &str) -> bool {
    let marked = line.trim_start();
    let unmarked = marked.strip_prefix(DONE).map_or(marked, str::trim_start);
    let Some((place, rest)) = unmarked
        .strip_prefix('[')
        .and_then(|after| after.split_once(']'))
    else {
        return false;
    };
    let counts: Vec<&str> = place.trim_start().split('/').collect();
    counts.len() <= 2 && counts.into_iter().all(is_count) && rest.starts_with(' ')
}

/// What stands before the time `line` ends in, `0.4 s`, `3 min 07 s`,
/// each figure said or a [`FIELD`], or the time left open whole as one
/// [`FIELD`], after white space.
fn timed(line: &str) -> Option<&str> {
    if let Some(before) = line
        .strip_suffix(FIELD)
        .and_then(|before| before.strip_suffix(' '))
        .filter(|before| !before.trim().is_empty())
    {
        return Some(before);
    }
    let (before, seconds) = line.strip_suffix(" s")?.rsplit_once(' ')?;
    if !(is_amount(seconds) || seconds == FIELD) {
        return None;
    }
    let minutes = before
        .strip_suffix(" min")
        .and_then(|before| before.rsplit_once(' '))
        .filter(|(_, minutes)| is_count(minutes) || *minutes == FIELD);
    Some(minutes.map_or(before, |(before, _)| before))
}

/// Whether `text` is a whole number.
fn is_count(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

/// Whether `text` is a number, a decimal fraction or whole.
fn is_amount(text: &str) -> bool {
    match text.split_once('.') {
        Some((whole, fraction)) => is_count(whole) && is_count(fraction),
        None => is_count(text),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

    use super::{
        Command, FIELD, LINES_LEFT_OUT, PROMPT, Status, Transcript, is_status_said, rendered,
    };

    /// The rules of the rendering, a row each: what it says, a source and
    /// what its reader is shown.
    ///
    /// The MC/DC sets of its decisions of several conditions (§7a rule 12),
    /// each pair differing in its one condition and in the outcome:
    ///
    /// - A line read as the status (`Transcript::read`): the output still
    ///   empty, no status read yet, and the line begins with `? `. The line
    ///   after the command in "a status line right after its command is
    ///   read" against: "a status line only right after its command"
    ///   (output not empty); the second `? 2` of "a status line once"
    ///   (a status read); "a line after its command that is no status"
    ///   (no `? `).
    /// - An error line (`Command::says_it_failed`): the line begins with
    ///   `error`, and `:` or `[` follows it. "an error line says the run
    ///   failed" against: "a warning says nothing of failing" (no `error`);
    ///   "a word that begins with error says nothing of failing" (neither
    ///   `:` nor `[`); "an error with its identifier says it too" holds the
    ///   `[` beside the `:`.
    const RULES: &[(&str, &str, &str)] = &[
        (
            "a status line right after its command is read",
            "$ atomos validate\n? 2\nValidate x\n",
            "$ atomos validate\nValidate x\n(exit status 2)\n",
        ),
        (
            "a status line once",
            "$ atomos validate\n? 2\n? 2\n",
            "$ atomos validate\n? 2\n(exit status 2)\n",
        ),
        (
            "a line after its command that is no status",
            "$ atomos validate\nValidate x\n",
            "$ atomos validate\nValidate x\n",
        ),
        (
            "an error line says the run failed",
            "$ atomos validate\n? 1\nerror: sleep: no\n",
            "$ atomos validate\nerror: sleep: no\n",
        ),
        (
            "a warning says nothing of failing",
            "$ atomos validate\n? 1\nwarning: sleep: no\n",
            "$ atomos validate\nwarning: sleep: no\n(exit status 1)\n",
        ),
        (
            "a word that begins with error says nothing of failing",
            "$ atomos validate\n? 1\nerrors: sleep: no\n",
            "$ atomos validate\nerrors: sleep: no\n(exit status 1)\n",
        ),
        (
            "a status line after an error is left out",
            "$ atomos validate\n? failed\nerror: refused: 1 refusal above\n",
            "$ atomos validate\nerror: refused: 1 refusal above\n",
        ),
        (
            "an error with its identifier says it too",
            "$ atomos validate\n? 1\nerror[schema-mismatch]: sleep: no\n",
            "$ atomos validate\nerror[schema-mismatch]: sleep: no\n",
        ),
        (
            "a failing run that prints nothing says its status",
            "$ atomos installer write x.img x.atomos.yaml\n? 141\n",
            "$ atomos installer write x.img x.atomos.yaml\n(exit status 141)\n",
        ),
        (
            "a run that fails saying no error says it at its end",
            "$ atomos test x.img\n? failed\nwarning: slow\nerrors: none\n",
            "$ atomos test x.img\nwarning: slow\nerrors: none\n(failed)\n",
        ),
        (
            "status 0 is success",
            "$ atomos --version\n? 0\natomos 0.1.0\n",
            "$ atomos --version\natomos 0.1.0\n",
        ),
        (
            "a step's time is left out",
            " \u{2713} [1/6] Read configuration and resolve variables [..] s\n",
            " \u{2713} [1/6] Read configuration and resolve variables\n",
        ),
        (
            "a time said is left out, in minutes too",
            " \u{2713} [ 4/12] Lay it out      3 min 07 s\n \u{2713} [5] Sign it  0.4 s\n",
            " \u{2713} [ 4/12] Lay it out\n \u{2713} [5] Sign it\n",
        ),
        (
            "a failed step says it failed",
            "   [2/6] Check schema and coherence        failed after [..] s\n",
            "   [2/6] Check schema and coherence        failed\n",
        ),
        (
            "a step that got no answer says it",
            "   [2/2] Ask the resolver        no answer after [..] s\n",
            "   [2/2] Ask the resolver        no answer\n",
        ),
        (
            "a step's words that end in `s` are no time",
            " \u{2713} [6/6] Wait  ages s\n",
            " \u{2713} [6/6] Wait  ages s\n",
        ),
        (
            "a step that was cached says it",
            " \u{2713} [3/6] Gather       cached\n",
            " \u{2713} [3/6] Gather       cached\n",
        ),
        (
            "a time on a line that is no step's is a field like any other",
            "note: it took [..] s\nTook  1.5 s\n",
            "note: it took \u{2026} s\nTook  1.5 s\n",
        ),
        (
            "a field is an ellipsis",
            "atomos 0.1.0 ([..] [..])\n",
            "atomos 0.1.0 (\u{2026} \u{2026})\n",
        ),
        (
            "a field before a column's gap keeps the column",
            "\u{2502} Cache  [..]    \u{2502}\n\u{2502} Holds  0 B     \u{2502}\n",
            "\u{2502} Cache  \u{2026}       \u{2502}\n\u{2502} Holds  0 B     \u{2502}\n",
        ),
        (
            "a box row with its border written is shown as it is",
            "\u{250c}\u{2500} Risk \u{2500}\u{2500}\u{2510}\n\u{2502} level low \u{2502}\n\
             \u{2514}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2518}\n",
            "\u{250c}\u{2500} Risk \u{2500}\u{2500}\u{2510}\n\u{2502} level low \u{2502}\n\
             \u{2514}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2518}\n",
        ),
        (
            "a line left out is an ellipsis",
            "$ atomos validate\nValidate x\n...\nerror: refused\n",
            "$ atomos validate\nValidate x\n\u{2026}\nerror: refused\n",
        ),
        (
            "a line left out keeps its indentation",
            "Test gw.efi\n \u{2713} [1/4] Start  6.0 s\n     ...\n ...  \n",
            "Test gw.efi\n \u{2713} [1/4] Start\n     \u{2026}\n \u{2026}\n",
        ),
        (
            "a command whose whole output is left out is the command alone",
            "$ mkdir first-image\n$ atomos build\n...\n$ atomos test x.img\n  ...  \n",
            "$ mkdir first-image\n$ atomos build\n$ atomos test x.img\n",
        ),
        (
            "the command line is as written",
            "$ atomos init --title \"My [..] image\"   \n",
            "$ atomos init --title \"My [..] image\"\n",
        ),
        (
            "a status line only right after its command",
            "$ atomos validate\nValidate x\n? 2\n",
            "$ atomos validate\nValidate x\n? 2\n",
        ),
        (
            "what stands before the first command is shown by the same rules",
            "[..]\n$ atomos validate\n",
            "\u{2026}\n$ atomos validate\n",
        ),
        ("nothing is nothing", "", ""),
    ];

    /// What is a step's line and its time, a row each condition: what it
    /// says, a line and how its reader is shown it.
    ///
    /// The MC/DC set of `is_step`'s decision -- a place closed by `]`, at
    /// most two counts, every count a number, a space after the place --
    /// is "a step's line" against "a place not closed", "a place of three
    /// numbers", "a place of no number" and "a place with no space after
    /// it", each differing from it in its one condition and its outcome.
    const STEPS: &[(&str, &str, &str)] = &[
        (
            "a step's line",
            " \u{2713} [1/6] Check 0.4 s",
            " \u{2713} [1/6] Check",
        ),
        (
            "a step's time left open as one field",
            " \u{2713} [1/6] Lay it out  [..]",
            " \u{2713} [1/6] Lay it out",
        ),
        (
            "a failed step's time left open as one field",
            "   [2/6] Check   failed after [..]",
            "   [2/6] Check   failed",
        ),
        (
            "an unanswered step's time left open as one field",
            "   [10/10] Ask   no answer after [..]",
            "   [10/10] Ask   no answer",
        ),
        (
            "a field before a step's time left open is an ellipsis",
            " \u{2713} [ 7/10] Open build cache in [..] [..]",
            " \u{2713} [ 7/10] Open build cache in \u{2026}",
        ),
        (
            "a step's time left open after a field and a column's gap",
            "   [ 9/10] Lay it in [..]  [..]  ",
            "   [ 9/10] Lay it in \u{2026}",
        ),
        (
            "words padded off a step's that are no time stay",
            " \u{2713} [5/6] Took  a while",
            " \u{2713} [5/6] Took  a while",
        ),
        (
            "words that end in `after` are no failure",
            " \u{2713} [1/1] Wait after 0.4 s",
            " \u{2713} [1/1] Wait after",
        ),
        (
            "a place of three numbers",
            " \u{2713} [1/2/3] Check 0.4 s",
            " \u{2713} [1/2/3] Check 0.4 s",
        ),
        (
            "a place of no number",
            " \u{2713} [a/6] Check 0.4 s",
            " \u{2713} [a/6] Check 0.4 s",
        ),
        (
            "a place not closed",
            " \u{2713} [1/6 Check 0.4 s",
            " \u{2713} [1/6 Check 0.4 s",
        ),
        (
            "a place with no space after it",
            " \u{2713} [1/6]Check 0.4 s",
            " \u{2713} [1/6]Check 0.4 s",
        ),
        (
            "minutes and seconds left open",
            " \u{2713} [1/6] Lay it out  [..] min [..] s",
            " \u{2713} [1/6] Lay it out",
        ),
        (
            "minutes that are no number are the step's words",
            " \u{2713} [1/6] Wait some min 07 s",
            " \u{2713} [1/6] Wait some min",
        ),
        (
            "a figure with no fraction after its point is no time",
            " \u{2713} [1/6] Wait  1. s",
            " \u{2713} [1/6] Wait  1. s",
        ),
    ];

    /// Verifies: REQ-DOCS-271. Technique: decision-table (a row for each
    /// rule of the rendering, and for each condition of a step's line and
    /// its time). Oracle: specification (the module's rules, CONTRIBUTING
    /// §8).
    #[test]
    fn each_rule_of_the_rendering_shows_its_transcript_as_the_terminal_did() {
        for (rule, source, shown) in RULES {
            assert_eq!(rendered(source), *shown, "{rule}");
        }
        for (rule, line, shown) in STEPS {
            assert_eq!(rendered(line), format!("{shown}\n"), "{rule}");
        }
        assert_eq!(super::timed("Wait 0.4 s"), Some("Wait"));
        assert_eq!(
            super::timed("[..]"),
            None,
            "a field with no words before it"
        );
        assert_eq!(
            super::timed("0.4 s"),
            None,
            "a time with no words before it"
        );
    }

    /// Verifies: REQ-DOCS-276. Technique: partition (a step's line ended,
    /// failed, or taking minutes; a line that ends in no time, one in a time
    /// with no words before it, one already written so). Oracle:
    /// specification.
    #[test]
    fn a_time_and_the_gap_before_it_are_written_as_one_field() {
        use super::time_as_field;
        for (line, written) in [
            (
                " \u{2713} [1/2] Hold it to /tmp/a/laptop.manifest.json          0.4 s",
                " \u{2713} [1/2] Hold it to /tmp/a/laptop.manifest.json [..] s",
            ),
            (
                "   [2/6] Check schema and coherence      failed after 12.3 s",
                "   [2/6] Check schema and coherence      failed after [..] s",
            ),
            (
                "   [3/6] Pack the system      3 min 07 s",
                "   [3/6] Pack the system [..] s",
            ),
            (
                "   [3/6] Pack the system [..] s",
                "   [3/6] Pack the system [..] s",
            ),
            ("note: nothing is timed here", "note: nothing is timed here"),
            ("it took ages s", "it took ages s"),
            ("0.4 s", "0.4 s"),
        ] {
            assert_eq!(time_as_field(line), written, "{line}");
        }
    }

    /// Verifies: REQ-DOCS-271. Technique: partition (a command, its status
    /// and its output; a status that is a number or a word). Oracle:
    /// specification (the notation, CONTRIBUTING §8).
    #[test]
    fn a_transcript_reads_as_its_commands_each_with_its_status_and_output() {
        let transcript = Transcript::read(
            "before\n$ atomos validate\n? 2\nerror: no\n$ atomos x\n? failed\n$ atomos y\n? no\n\n",
        );
        assert_eq!(transcript.before, ["before"]);
        assert_eq!(
            transcript.commands,
            [
                Command {
                    typed: "atomos validate",
                    status: Status::Exits(2),
                    output: vec!["error: no"],
                },
                Command {
                    typed: "atomos x",
                    status: Status::Fails,
                    output: Vec::new(),
                },
                Command {
                    typed: "atomos y",
                    status: Status::Fails,
                    output: vec![""],
                },
            ]
        );
        assert!(transcript.commands[0].says_it_failed());
        assert!(!transcript.commands[1].says_it_failed());
        assert!(
            !transcript.commands[1].output_left_out(),
            "nothing is no lines left out"
        );
        assert!(
            Transcript::read("$ a\n...\n").commands[0].output_left_out()
                && !Transcript::read("$ a\n...\nb\n").commands[0].output_left_out()
        );
        assert!(
            !Transcript::read("$ a\n? failed\nerrors\nerror\n").commands[0].says_it_failed(),
            "an error line is `error:` or `error[`"
        );
        assert_eq!(
            Transcript::read("$ a\n? 1\n? 2\n").commands[0].output,
            ["? 2"],
            "one status line"
        );
    }

    /// Verifies: REQ-DOCS-271. Technique: partition (the status said with
    /// a number and without; lines that differ from it in one of its
    /// parts, and the status of success). Oracle: specification (the
    /// module's rule of the status line): the line the rendering ends a
    /// failed run's output with is told from the other lines it shows, so
    /// that a page can show it as a failure.
    #[test]
    fn the_status_said_at_a_command_s_end_is_told_from_what_it_prints() {
        for source in [
            "$ atomos test x.img\n? failed\nwarning: slow\n",
            "$ atomos installer write x.img\n? 141\n",
        ] {
            let shown = rendered(source);
            let said: Vec<&str> = shown.lines().filter(|line| is_status_said(line)).collect();
            assert_eq!(
                said,
                shown.lines().last().into_iter().collect::<Vec<_>>(),
                "{shown}"
            );
        }
        for line in [
            "(exit status x)",
            "(exit status 2",
            "exit status 2)",
            "(exit status 0)",
            "(failed) ",
            "failed",
            "$ atomos test x.img",
        ] {
            assert!(!is_status_said(line), "{line}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-DOCS-271. Technique: property (any lines of the
        /// characters a transcript is written in). Oracle: specification:
        /// the reader is shown every command as it is typed, in order, and
        /// no line of what they print in the notation.
        #[test]
        fn a_reader_is_shown_every_command_and_none_of_the_notation(
            lines in proptest::collection::vec("[$? .\\[\\]a-z0-9:\u{2713}\u{2502}-]{0,24}", 0..12)
        ) {
            let source = lines.join("\n");
            let shown = rendered(&source);
            let typed: Vec<String> = Transcript::read(&source)
                .commands
                .iter()
                .map(|command| format!("{PROMPT}{}", command.typed.trim_end()))
                .collect();
            let mut commands = Vec::new();
            for line in shown.lines() {
                if line.starts_with(PROMPT) {
                    commands.push(line.to_owned());
                    continue;
                }
                prop_assert!(!line.contains(FIELD), "{line:?} of {source:?}");
                prop_assert!(line.trim() != LINES_LEFT_OUT, "{line:?} of {source:?}");
            }
            prop_assert_eq!(commands, typed);
            prop_assert_eq!(shown.lines().count() > 0, !source.is_empty());
        }

        /// Verifies: REQ-DOCS-271. Technique: property. Oracle:
        /// specification: a transcript that writes no notation is shown as
        /// it is written, but for the white space at its lines' ends.
        #[test]
        fn a_transcript_without_the_notation_is_shown_as_written(
            lines in proptest::collection::vec("[a-z:\u{2502}\u{2500} ]{0,24}", 0..12)
        ) {
            let source: String = lines.iter().flat_map(|line| [line.as_str(), "\n"]).collect();
            let trimmed: String = lines.iter().flat_map(|line| [line.trim_end(), "\n"]).collect();
            prop_assert_eq!(rendered(&source), trimmed);
        }
    }
}
