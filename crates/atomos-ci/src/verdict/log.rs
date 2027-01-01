// SPDX-License-Identifier: Apache-2.0

//! A test job's log read for its tests: which test programs ran, each test
//! each said it ran and how it came out, the cause each failed test gave
//! -- its panic's site and message -- and each program that failed without
//! naming a test that failed in it.
//!
//! The log is what the test programs' runner ([`crate::programs`]) writes
//! of a step's programs, as cargo writes it: `     Running <program>`
//! before what a program said,
//! libtest's `test <name> ... ok`, `... FAILED` and `... ignored` lines,
//! `---- <name> stdout ----` before what a failed test printed, its
//! `panicked at <file>:<line>:<column>:` and the message on the lines after,
//! a `harness = false` target's `FAILED: <check>`, and after a program that
//! failed `error: test failed: <program> of <crate> ended with status <n>`.
//! A line that is none of these is a program's own output and is passed
//! over: whatever the log holds, it is read, and nothing it says stops the
//! reading.
//!
//! A test's own children say their tests into the same log, and the frames
//! libtest writes tell them apart from the program's own: a program's run
//! opens with `running <n> test(s)` and closes with its `test result:
//! ...`; a run that opens inside it is a child's, a test's
//! program started by one of its tests, and so is all it says until its own
//! `test result:`; and the lines after a failed test's heading in the
//! run's failures (`---- <name> stdout ----`, libtest-mimic's `---- <name>
//! ----`) until the next heading, `failures:` or `test result:` are what
//! that test printed. Of a child's run and a test's printed output nothing
//! is read as a test of the program; everything else the program says of
//! its tests is, so that a failure stands in the verdict whatever its
//! program lists. The runner's own lines -- a program's heading and its
//! failure's line -- are the runner's wherever they stand and close every
//! frame, so that a frame a crashed child left open hides no program after
//! it. What such a frame hid of the program's own word is named by the
//! failures its run listed last, `failures:` and the names under it before
//! its `test result:`, as libtest and libtest-mimic end a run -- every
//! run's end after the last test said, as any of them could be the
//! program's, never one chosen -- and the program's failure stands unnamed
//! beside them, as the names may not be all, nor all its own.

use std::collections::BTreeMap;

/// How many lines after a failed test's heading its panic is looked for:
/// libtest prints the panic first, a test's own output before it at most
/// a few screens.
const PANIC_WITHIN: usize = 400;

/// A test program the log names, by its file: what it is -- its package
/// and its target -- is its recorded start's to say
/// ([`crate::programs::recorded::Recorded::identity`]), never guessed from
/// the file's name, which a crate's library and its main binary share.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Program {
    /// The program's file, as the log names it.
    pub path: String,
}

/// How a test came out, as the log says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Came {
    /// It passed.
    Passed,
    /// It was ignored.
    Ignored,
    /// It failed: where it panicked, `<file>:<line>:<column>`, and the
    /// first line of its message, where the log holds them.
    Failed {
        /// The panic's site.
        site: Option<String>,
        /// The panic's message, its first line.
        message: Option<String>,
    },
}

/// A test the log says ran.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ran {
    /// The program it ran in, an index into [`Read::programs`].
    pub program: usize,
    /// Its name, as libtest names it.
    pub name: String,
    /// How it came out.
    pub came: Came,
    /// Whether libtest named it, so that it can be run alone by its name:
    /// a `harness = false` target's check cannot.
    pub libtest: bool,
    /// Whether its failure is a property's, whose input a run by its name
    /// draws anew: it is not run again.
    pub property: bool,
}

/// What a test job's log says of its tests.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Read {
    /// Every program the log names, in the order first named.
    pub programs: Vec<Program>,
    /// Every test the log says ran, each once: its last word on it.
    pub tests: Vec<Ran>,
    /// Every program that failed, and how it ended, as the log says it:
    /// an index into [`Read::programs`].
    pub failed: Vec<(usize, String)>,
    /// Every finding of the stage, `  FAIL  ...`, in order: whether a
    /// failed program's line came before it since the finding before --
    /// a finding of failed tests -- or not.
    pub findings: Vec<bool>,
    /// The findings the stage counted at its end, `<n> finding(s) in stage
    /// <stage>`, where it says it.
    pub counted: Option<usize>,
    /// Whether a program ran past its deadline or was not started: no test
    /// of it is named, and its finding is no test's.
    pub cut_short: bool,
    /// The programs whose run was still open at their failure's line: the
    /// program's own cut short, or a test's child's that never said its
    /// `test result:`, which kept what the program said after it from
    /// being read as its own, but for the failures its own run listed
    /// last. An index into [`Read::programs`].
    pub unfinished: Vec<usize>,
    /// Every program the log says was not started -- the run ended first,
    /// at a red or past a bound, while it waited behind others: an index
    /// into [`Read::programs`]. None of its tests ran, so none passed.
    pub not_started: Vec<usize>,
    /// Every failed test of [`Read::tests`] with what was said of it, in
    /// the order its program's tests were given to it ([`FailedTest`]).
    pub said: Vec<FailedTest>,
}

/// A failed test, and what the log said of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailedTest {
    /// The program it ran in, an index into [`Read::programs`].
    pub program: usize,
    /// Its name, as libtest names it.
    pub name: String,
    /// What was said of it, its lines joined: those between the program's
    /// word on the test before it -- its result, its run's opening, the
    /// runner's heading -- and its own `FAILED`, where a test the program
    /// runs on its own thread and the atomos Desktop's harness say what
    /// they printed; and those under its heading in the run's failures,
    /// where libtest says what a test on a thread of its own printed. What
    /// another test or a test's child wrote to the program's streams in
    /// that span is among them, a child's own run of tests too, which is
    /// said of the test that started it and is no test of the program's.
    pub said: String,
}

impl Read {
    /// The programs that failed and named no test that failed in them --
    /// an abort, a signal, a test harness that ended before its verdict --
    /// and those that failed with their run unfinished
    /// ([`Read::unfinished`]), whose failures named may not be all.
    #[must_use]
    pub fn unnamed(&self) -> Vec<(usize, &str)> {
        self.failed
            .iter()
            .filter(|(program, _)| {
                self.unfinished.contains(program)
                    || !self.tests.iter().any(|test| {
                        test.program == *program && matches!(test.came, Came::Failed { .. })
                    })
            })
            .map(|(program, how)| (*program, how.as_str()))
            .collect()
    }
}

/// The program named by a failure's line, `error: test failed: <program>
/// of <crate> ended with status <n>`: its file and how it ended.
fn failure_line(line: &str) -> Option<(&str, &str)> {
    let rest = line.strip_prefix("error: test failed: ")?;
    let (program, rest) = rest.split_once(" of ")?;
    let (krate, how) = rest.split_once(' ')?;
    (!program.is_empty() && !krate.is_empty()).then_some((program, how))
}

/// A libtest result line, `test <name> ... <result>`: the name and how it
/// came out, where the result is one libtest writes.
fn result_line(line: &str) -> Option<(&str, Came)> {
    let rest = line.strip_prefix("test ")?;
    let (name, result) = rest.rsplit_once(" ... ")?;
    let name = bare(name);
    let came = result_said(result)?;
    (!name.is_empty()).then_some((name, came))
}

/// The modes libtest writes after a test's name on its result line, ` -
/// <mode>`: a `should_panic` test's, a doc test's that must not compile,
/// and one only compiled (`no_run`). Its heading and its program's listing
/// name it without.
const MODES: &[&str] = &[" - should panic", " - compile fail", " - compile"];

/// A test's name as its result line writes it, `name`, made the name its
/// heading and its program's listing say: the padding libtest gives a name
/// to the longest of its program's where it runs on one thread, and the
/// mode it writes after it ([`MODES`]), are no part of it.
fn bare(name: &str) -> &str {
    let name = name.trim();
    MODES
        .iter()
        .find_map(|mode| name.strip_suffix(mode))
        .unwrap_or(name)
        .trim()
}

/// Whether `line` opens a libtest run, `running <n> test` or `running <n>
/// tests`, as libtest and libtest-mimic write it.
fn running_line(line: &str) -> bool {
    line.strip_prefix("running ")
        .and_then(|rest| rest.split_once(' '))
        .is_some_and(|(count, noun)| {
            !count.is_empty()
                && count.bytes().all(|byte| byte.is_ascii_digit())
                && (noun == "test" || noun == "tests")
        })
}

/// The test a failure's heading in a run's failures names, and whether it
/// is libtest's own form: libtest's `---- <name> stdout ----`, and, `mimic`
/// -- after the run's `failures:`, where libtest-mimic writes its own and
/// libtest has written none of its form -- `---- <name> ----`, a name
/// without whitespace: the harnesses that write this form name a test by
/// its function, and a line a test printed in this form with words in it
/// is no heading.
fn heading(line: &str, mimic: bool) -> Option<(&str, bool)> {
    let rest = line.strip_prefix("---- ")?;
    let (name, libtest) = match rest.strip_suffix(" stdout ----") {
        Some(name) => (name, true),
        None => (
            rest.strip_suffix(" ----")
                .filter(|name| mimic && !name.contains(char::is_whitespace))?,
            false,
        ),
    };
    (!name.is_empty()).then_some((name, libtest))
}

/// Where a line of a program's output stands in libtest's frames: in the
/// program's own run, in a run of a test's child inside it, in what a
/// failed test printed. The frames are libtest's grammar, the module's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Frames {
    /// The libtest runs open: the program's own the first, each after it
    /// a child's, opened inside it by one of its tests.
    runs: usize,
    /// Whether the line is in what a failed test printed: after its
    /// heading in the program's own run, before the next heading, the run's
    /// `failures:` or its `test result:`.
    printed: bool,
    /// Whether the program's own run has said `failures:`: the headings of
    /// its failed tests follow it.
    failures: bool,
    /// Whether a heading of the program's own failures was libtest's own
    /// form: its harness is libtest, and libtest-mimic's form is no heading.
    libtest: bool,
}

impl Frames {
    /// Whether a line here is the program's own word on its tests: in no
    /// child's run and in no failed test's printed output.
    fn own(self) -> bool {
        self.runs <= 1 && !self.printed
    }

    /// Whether a failure's heading here is one of the program's own: in no
    /// child's run.
    fn heads(self) -> bool {
        self.runs <= 1
    }

    /// The frames after `line`, a run's opening, its result, or its
    /// `failures:`; none of these, the frames as they were.
    fn after(self, line: &str) -> Self {
        if running_line(line) {
            Self {
                runs: self.runs + 1,
                ..self
            }
        } else if line.starts_with("test result: ") {
            if self.runs >= 2 {
                // A child's run ended: the program's own goes on.
                Self {
                    runs: self.runs - 1,
                    ..self
                }
            } else {
                Self::default()
            }
        } else if line == "failures:" && self.heads() {
            Self {
                printed: false,
                failures: true,
                ..self
            }
        } else {
            self
        }
    }
}

/// A panic's site in a line `thread '<name>' (<id>) panicked at
/// <file>:<line>:<column>:`.
fn panic_site(line: &str) -> Option<&str> {
    let (_, rest) = line.split_once("' panicked at ").or_else(|| {
        line.split_once(") panicked at ")
            .filter(|(before, _)| before.starts_with("thread '"))
    })?;
    let site = rest.strip_suffix(':').unwrap_or(rest);
    (!site.is_empty()).then_some(site)
}

/// The test a line `test <name> ... ` opens whose result comes on a line of
/// its own after what the test printed -- the atomos Desktop's harness
/// writes every test so, and libtest a test it runs on one thread before
/// its result: the test's name. What the test printed first may follow on
/// the same line, as the harness writes no line's end after the name (the
/// Camera's `test <name> ... <5>the microphones cannot be listed`); a
/// result there is a result line's, never a test's output.
fn opened(line: &str) -> Option<&str> {
    let (name, printed) = line.strip_prefix("test ")?.split_once(" ... ")?;
    if !printed.is_empty() && result_said(printed).is_some() {
        return None;
    }
    let name = bare(name);
    (!name.is_empty() && !name.contains(' ')).then_some(name)
}

/// How a test came out, as libtest's result after its name says it.
fn result_said(result: &str) -> Option<Came> {
    if result == "ok" {
        Some(Came::Passed)
    } else if result == "FAILED" {
        Some(Came::Failed {
            site: None,
            message: None,
        })
    } else if result == "ignored" || result.starts_with("ignored, ") {
        Some(Came::Ignored)
    } else {
        None
    }
}

/// A result on a line of its own, after a test [`opened`].
fn result_alone(line: &str) -> Option<Came> {
    match line {
        "ok" => Some(Came::Passed),
        "FAILED" => Some(Came::Failed {
            site: None,
            message: None,
        }),
        "ignored" => Some(Came::Ignored),
        _ => None,
    }
}

/// The test a program was still running when it was cut off, as its
/// output `text` says it: the last test it opened and gave no result --
/// or, where libtest ran threads and names a test only once it ends, the
/// last it said was running a minute on.
#[must_use]
pub fn cut_off(text: &str) -> Option<String> {
    let mut order: Vec<String> = Vec::new();
    let mut results: BTreeMap<String, bool> = BTreeMap::new();
    let mut open: Option<String> = None;
    for line in text.lines() {
        if let Some(name) = opened(line) {
            order.retain(|seen| seen != name);
            order.push(name.to_owned());
            results.entry(name.to_owned()).or_insert(false);
            open = Some(name.to_owned());
        } else if let Some((name, _)) = result_line(line) {
            if !results.contains_key(name) {
                order.push(name.to_owned());
            }
            results.insert(name.to_owned(), true);
            open = None;
        } else if result_alone(line).is_some() {
            if let Some(name) = open.take() {
                results.insert(name, true);
            }
        } else if let Some(name) = line
            .strip_prefix("test ")
            .and_then(|rest| rest.split_once(" has been running for over "))
            .map(|(name, _)| name)
        {
            order.retain(|seen| seen != name);
            order.push(name.to_owned());
            results.entry(name.to_owned()).or_insert(false);
        }
    }
    order
        .into_iter()
        .rev()
        .find(|name| results.get(name) == Some(&false))
}

/// The program a runner's heading `     Running <program>` names -- indented,
/// unlike a test's own words that begin alike -- or nothing on any other line.
fn runner_heading(line: &str) -> Option<&str> {
    line.starts_with(' ')
        .then(|| line.trim_start().strip_prefix("Running "))
        .flatten()
        .map(str::trim)
}

/// The log `text` read.
#[must_use]
pub fn read(text: &str) -> Read {
    let lines: Vec<&str> = text.lines().collect();
    let mut reading = Reading::default();
    let mut index = 0;
    let mut failed_since = false;
    // The test whose result comes on a line of its own, after what it
    // printed, and the first panic it printed: its site and message.
    let mut open: Option<String> = None;
    let mut panicked: Option<(String, Option<String>)> = None;
    // Where the line stands in libtest's frames of the program it is of,
    // the line its output starts at, and the line after the program's last
    // word on its tests, where what is said of the next one begins.
    let mut frames = Frames::default();
    let mut start = 0;
    let mut since = 0;
    while index < lines.len() {
        let line = lines[index];
        let shown = plain(line);
        let own = frames.own();
        if shown.starts_with("  FAIL  ") {
            reading.read.findings.push(failed_since);
            failed_since = false;
        } else if let Some(count) = counted_line(&shown) {
            reading.read.counted = Some(count);
        } else if line.starts_with("DEADLINE") {
            reading.read.cut_short = true;
        } else if line.starts_with("(not started") {
            reading.read.cut_short = true;
            // The runner says it on the line right after the program's own
            // heading; the same words further on are a test's output.
            if let Some(at) = reading.current
                && index > 0
                && runner_heading(lines[index - 1]).is_some()
                && !reading.read.not_started.contains(&at)
            {
                reading.read.not_started.push(at);
            }
        } else if line.trim_start().starts_with("Running ") {
            if let Some(program) = runner_heading(line) {
                // What the program before said of its tests is all it said.
                reading.flush();
                reading.current = Some(reading.program(program));
                frames = Frames::default();
                start = index + 1;
                since = index + 1;
            }
        } else if let Some((program, how)) = failure_line(line) {
            reading.failed(program, how, &lines[start..index], frames.runs > 0);
            start = index + 1;
            since = index + 1;
            reading.current = None;
            failed_since = true;
            frames = Frames::default();
        } else if running_line(line) || line.starts_with("test result: ") || line == "failures:" {
            let heads = frames.heads();
            frames = frames.after(line);
            // The program's own frame ends what is said of a test; a
            // child's opening and end are said of the test that started it.
            if heads && frames.heads() {
                since = index + 1;
            }
        } else if frames.heads()
            && let Some((name, libtest)) = heading(line, frames.failures && !frames.libtest)
        {
            frames.printed = true;
            frames.libtest |= libtest;
            let mimic = frames.failures && !frames.libtest;
            reading.headed(name, &section_after(&lines[index + 1..], mimic));
        } else if !own {
            // A child's run, or what a failed test printed: no word of the
            // program's own on its tests.
        } else if let Some(name) = opened(line) {
            open = Some(name.to_owned());
            panicked = None;
        } else if let Some(came) = result_alone(line)
            && let Some(name) = open.take()
        {
            // Its panic came before its result, among what it printed, and
            // is its cause: the atomos Desktop's harness says a failure's
            // site nowhere else.
            let came = match (came, panicked.take()) {
                (Came::Failed { .. }, Some((site, message))) => Came::Failed {
                    site: Some(site),
                    message,
                },
                (came, _) => came,
            };
            reading.ran_said(&name, came, true, false, &lines[since..index]);
            since = index + 1;
        } else if open.is_some()
            && panicked.is_none()
            && let Some(site) = panic_site(line)
        {
            panicked = Some((site.to_owned(), message_after(&lines[index + 1..])));
        } else if let Some((name, came)) = result_line(line) {
            reading.ran_said(name, came, true, false, &lines[since..index]);
            since = index + 1;
        } else if let Some(check) = line.strip_prefix("FAILED: ") {
            reading.ran(
                check.trim(),
                Came::Failed {
                    site: None,
                    message: None,
                },
                false,
                false,
            );
        }
        index += 1;
    }
    reading.finish()
}

/// `line` as a person reads it: its colour's escapes, where it has them,
/// passed over -- a finding of `ci/legacy.sh` is `  FAIL  <what>`, its
/// stage's count `  <n> finding(s) in stage <stage>`.
fn plain(line: &str) -> String {
    let mut plain = String::with_capacity(line.len());
    let mut escaped = false;
    for character in line.chars() {
        match (escaped, character) {
            (false, '\u{1b}') => escaped = true,
            (true, 'm') => escaped = false,
            (true, _) => {}
            (false, character) => plain.push(character),
        }
    }
    plain
}

/// The count of a stage's findings its last line says, `  <n> finding(s)
/// in stage <stage>`.
fn counted_line(line: &str) -> Option<usize> {
    let (count, rest) = line.trim_start().split_once(' ')?;
    rest.starts_with("finding(s) in stage ")
        .then(|| count.parse().ok())
        .flatten()
}

/// The first panic in `after`, the lines after a failed test's heading,
/// before the next heading -- of libtest-mimic's form too, `mimic` -- the
/// run's `failures:` or its `test result:`: its site and its message's
/// first line. A child's run the test printed ends nothing, and a panic in
/// it is the child's.
fn panic_after(after: &[&str], mimic: bool) -> (Option<String>, Option<String>, bool) {
    panic_in(&section_after(after, mimic))
}

/// The lines of a failed test's section in `after`, the lines after its
/// heading, before the next heading -- of libtest-mimic's form too,
/// `mimic` -- the run's `failures:` or its `test result:`, each with
/// whether it is the test's own and in no child's run of it.
fn section_after<'a>(after: &[&'a str], mimic: bool) -> Vec<(&'a str, bool)> {
    let mut section: Vec<(&str, bool)> = Vec::new();
    let mut children = Frames {
        runs: 1,
        ..Frames::default()
    };
    for line in after {
        let own = children.heads();
        children = children.after(line);
        let ended = heading(line, mimic).is_some()
            || *line == "failures:"
            || line.starts_with("test result: ");
        // The runner's own lines end the program, wherever they stand.
        let runner = failure_line(line).is_some()
            || (line.starts_with(' ') && line.trim_start().starts_with("Running "));
        if runner || (own && children.heads() && ended) {
            break;
        }
        section.push((line, own && children.heads()));
    }
    section
}

/// The first panic among the first [`PANIC_WITHIN`] lines of a failed
/// test's `section` ([`section_after`]) that are its own: its site and its
/// message's first line; and whether it is a property's.
fn panic_in(section: &[(&str, bool)]) -> (Option<String>, Option<String>, bool) {
    let section = &section[..section.len().min(PANIC_WITHIN)];
    // proptest says the input it shrank a failure to.
    let property = section
        .iter()
        .any(|(line, _)| line.contains("minimal failing input"));
    for (offset, (line, own)) in section.iter().enumerate() {
        if *own && let Some(site) = panic_site(line) {
            let rest: Vec<&str> = section[offset + 1..]
                .iter()
                .map(|(line, _)| *line)
                .collect();
            return (Some(site.to_owned()), message_after(&rest), property);
        }
    }
    (None, None, property)
}

/// The failures a program's own run listed last, read from `output`, what
/// the program said before its failure's line, where a run left open hid
/// its own word: libtest and libtest-mimic end their run with the list,
/// `failures:` and a name a line, each indented four spaces, before its
/// `test result:`. Which run's end is the program's own the frames left
/// open cannot say, so every run's end that could be the last is read --
/// each `test result:` after the last test the output said (`test <name>
/// ...` or `running <n> tests`), as a word of a run still going is no
/// run's end -- each name once, its cause its heading's before its list,
/// where the output holds one. Each failure: its name, how it came out,
/// and whether its failure is a property's.
fn listed_last<'a>(output: &[&'a str]) -> Vec<(&'a str, Came, bool)> {
    let said = output.iter().rposition(|line| {
        running_line(line) || (line.starts_with("test ") && !line.starts_with("test result: "))
    });
    let after = said.map_or(0, |said| said + 1);
    let mut failures: Vec<(&'a str, Came, bool)> = Vec::new();
    for result in (after..output.len()).filter(|at| output[*at].starts_with("test result: ")) {
        for name in listed_before(&output[..result]) {
            if failures.iter().any(|(named, _, _)| *named == name) {
                continue;
            }
            let headed = output[..result]
                .iter()
                .rposition(|line| heading(line, true).is_some_and(|(headed, _)| headed == name));
            let (site, message, property) = headed.map_or((None, None, false), |at| {
                let libtest = heading(output[at], true).is_some_and(|(_, libtest)| libtest);
                panic_after(&output[at + 1..result], !libtest)
            });
            failures.push((name, Came::Failed { site, message }, property));
        }
    }
    failures
}

/// The names a run's end lists directly at the end of `before`, the lines
/// before its `test result:`: `failures:` and a name a line under it,
/// indented four spaces, blank lines aside; none where the lines are not
/// such a list.
fn listed_before<'a>(before: &[&'a str]) -> Vec<&'a str> {
    let mut names = Vec::new();
    for line in before
        .iter()
        .rev()
        .skip_while(|line| line.trim().is_empty())
    {
        if *line == "failures:" {
            names.reverse();
            return names;
        }
        match line.strip_prefix("    ").map(bare) {
            Some(name) if !name.is_empty() => names.push(name),
            _ => return Vec::new(),
        }
    }
    Vec::new()
}

/// A panic's message, the first of the lines `after` its site's line:
/// its first line, where it is not empty.
fn message_after(after: &[&str]) -> Option<String> {
    after
        .first()
        .map(|message| message.trim())
        .filter(|message| !message.is_empty())
        .map(str::to_owned)
}

/// The log as far as it is read.
#[derive(Default)]
struct Reading {
    read: Read,
    /// The program whose heading came last and that has not ended yet.
    current: Option<usize>,
    /// The tests said since the last program ended, by name.
    pending: BTreeMap<String, Pending>,
}

/// A test said since the last program ended: the program it ran in, where
/// one was running, and what was said of it ([`Ran`]).
struct Pending {
    program: Option<usize>,
    came: Came,
    libtest: bool,
    property: bool,
    said: Vec<String>,
}

impl Pending {
    /// The test `name` as read, of `program`, and what was said of it where
    /// it failed.
    fn ran(self, program: usize, name: String) -> (Ran, Option<FailedTest>) {
        let said = matches!(self.came, Came::Failed { .. }).then(|| FailedTest {
            program,
            name: name.clone(),
            said: self.said.join("\n"),
        });
        let ran = Ran {
            program,
            name,
            came: self.came,
            libtest: self.libtest,
            property: self.property,
        };
        (ran, said)
    }
}

impl Reading {
    /// The index of the program of file `path`, named now or before.
    fn program(&mut self, path: &str) -> usize {
        let found = self
            .read
            .programs
            .iter()
            .position(|program| program.path == path);
        found.unwrap_or_else(|| {
            self.read.programs.push(Program {
                path: path.to_owned(),
            });
            self.read.programs.len() - 1
        })
    }

    /// The test `name` said to have come out so, `libtest` naming it and
    /// a `property`'s or not: a failure's heading and its result line said
    /// of one test are one failure, its cause kept.
    fn ran(&mut self, name: &str, came: Came, libtest: bool, property: bool) {
        self.ran_said(name, came, libtest, property, &[]);
    }

    /// [`Reading::ran`], and `said` of it besides where it `came` out
    /// failed: what the log said of the test in the span its result or its
    /// heading closes. A passed or ignored test's span is never kept -- the
    /// reader reads every stage's test log, whose passing programs may say
    /// megabytes.
    fn ran_said(&mut self, name: &str, came: Came, libtest: bool, property: bool, said: &[&str]) {
        let current = self.current;
        let entry = self
            .pending
            .entry(name.to_owned())
            .or_insert_with(|| Pending {
                program: current,
                came: came.clone(),
                libtest,
                property,
                said: Vec::new(),
            });
        if matches!(came, Came::Failed { .. }) {
            entry
                .said
                .extend(said.iter().map(|line| (*line).to_owned()));
        }
        entry.program = entry.program.or(current);
        entry.libtest = entry.libtest && libtest;
        entry.property = entry.property || property;
        entry.came = match (&entry.came, came) {
            (
                Came::Failed {
                    site: Some(site),
                    message,
                },
                Came::Failed { site: None, .. },
            ) => Came::Failed {
                site: Some(site.clone()),
                message: message.clone(),
            },
            (_, came) => came,
        };
    }

    /// The program `path` failed, `how`, its `output` since its heading
    /// read, its run `open` or not: a run left open hid what the program
    /// said after it, and its own run's last word, the failures it listed,
    /// names them. What failed since the program's heading was its.
    fn failed(&mut self, path: &str, how: &str, output: &[&str], open: bool) {
        let at = self.program(path);
        if open {
            for (name, came, property) in listed_last(output) {
                self.ran(name, came, true, property);
            }
            self.read.unfinished.push(at);
        }
        self.claim(at);
        self.read.failed.push((at, how.to_owned()));
    }

    /// The failure `name` its heading in the run's failures says, with its
    /// `section` ([`section_after`]): its panic, and what it printed. A
    /// property's failure is its input's, which a run by its name draws
    /// anew: it is not run again.
    fn headed(&mut self, name: &str, section: &[(&str, bool)]) {
        let (site, message, property) = panic_in(section);
        let printed: Vec<&str> = section.iter().map(|(line, _)| *line).collect();
        self.ran_said(
            name,
            Came::Failed { site, message },
            true,
            property,
            &printed,
        );
    }

    /// A test given to its program, and what was said of it where it failed.
    fn give(&mut self, (ran, said): (Ran, Option<FailedTest>)) {
        self.read.tests.push(ran);
        self.read.said.extend(said);
    }

    /// The tests said since the last program ended given to the program
    /// `at`, which ended now: the coverage stage's log keeps only the
    /// failures' headings, with no program's heading before them.
    fn claim(&mut self, at: usize) {
        for (name, pending) in std::mem::take(&mut self.pending) {
            let program = pending.program.unwrap_or(at);
            self.give(pending.ran(program, name));
        }
    }

    /// The tests said of a program given to it, where they ran in one;
    /// those said of none wait for a program's failure.
    fn flush(&mut self) {
        let mut waiting = BTreeMap::new();
        for (name, pending) in std::mem::take(&mut self.pending) {
            match pending.program {
                Some(program) => self.give(pending.ran(program, name)),
                None => {
                    waiting.insert(name, pending);
                }
            }
        }
        self.pending = waiting;
    }

    /// What was read, the tests of a program that never ended given to
    /// the program they ran in; those with none are passed over.
    fn finish(mut self) -> Read {
        self.flush();
        self.read
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Came, FailedTest, Program, Ran, listed_last, read};

    /// A step's log as the test programs' runner writes it: one program that
    /// passed, one whose test failed with its panic, one that ended by a
    /// signal before libtest's verdict.
    const LOG: &str = "     Running /w/debug/build/atomos-a/0123abcd/out/atomos_a-0123456789abcdef\n\
running 2 tests\n\
test one::passes ... ok\n\
test one::ignored ... ignored, the reason\n\
\n\
test result: ok. 1 passed; 0 failed; 1 ignored\n\
\x20    Running /w/debug/build/atomos-b/0123abcd/out/window-fedcba9876543210\n\
running 2 tests\n\
test opens ... ok\n\
test closes ... FAILED\n\
\n\
failures:\n\
\n\
---- closes stdout ----\n\
a line the test printed\n\
\n\
thread 'closes' (4711) panicked at crates/atomos-b/tests/window.rs:61:9:\n\
assertion failed: 3 windows\n\
note: run with `RUST_BACKTRACE=1`\n\
\n\
failures:\n\
    closes\n\
\n\
test result: FAILED. 1 passed; 1 failed\n\
error: test failed: /w/debug/build/atomos-b/0123abcd/out/window-fedcba9876543210 of atomos-b ended with status 101\n\
\x20    Running /w/debug/deps/aborts-00ff00ff00ff00ff\n\
running 1 test\n\
error: test failed: /w/debug/deps/aborts-00ff00ff00ff00ff of atomos-c ended with status 139\n";

    /// Verifies: REQ-CI-602.
    /// Technique: equivalence partitioning over libtest's outcomes --
    /// passed, ignored, failed with a panic, a program ended before its
    /// verdict -- each class once in one log. Oracle: libtest's and
    /// the test programs' runner's documented line forms.
    #[test]
    fn every_test_is_read_with_its_program_and_how_it_came_out() {
        let read = read(LOG);
        assert_eq!(
            read.programs,
            [
                Program {
                    path: "/w/debug/build/atomos-a/0123abcd/out/atomos_a-0123456789abcdef"
                        .to_owned(),
                },
                Program {
                    path: "/w/debug/build/atomos-b/0123abcd/out/window-fedcba9876543210".to_owned(),
                },
                Program {
                    path: "/w/debug/deps/aborts-00ff00ff00ff00ff".to_owned(),
                },
            ]
        );
        let mut tests = read.tests.clone();
        tests.sort_by(|a, b| a.name.cmp(&b.name));
        assert_eq!(
            tests,
            [
                Ran {
                    program: 1,
                    name: "closes".to_owned(),
                    came: Came::Failed {
                        site: Some("crates/atomos-b/tests/window.rs:61:9".to_owned()),
                        message: Some("assertion failed: 3 windows".to_owned()),
                    },
                    libtest: true,
                    property: false,
                },
                Ran {
                    program: 0,
                    name: "one::ignored".to_owned(),
                    came: Came::Ignored,
                    libtest: true,
                    property: false,
                },
                Ran {
                    program: 0,
                    name: "one::passes".to_owned(),
                    came: Came::Passed,
                    libtest: true,
                    property: false,
                },
                Ran {
                    program: 1,
                    name: "opens".to_owned(),
                    came: Came::Passed,
                    libtest: true,
                    property: false,
                },
            ]
        );
        assert_eq!(
            read.failed,
            [
                (1, "ended with status 101".to_owned()),
                (2, "ended with status 139".to_owned())
            ]
        );
        assert_eq!(read.unnamed(), [(2, "ended with status 139")]);
    }

    /// Verifies: REQ-CI-602. Technique: equivalence partitioning -- the
    /// coverage stage's log, which keeps only each failure's heading and
    /// its program's failure line, no program's heading before them.
    /// Oracle: `coverage_run_failed` in ci/legacy.sh, which greps exactly
    /// those lines.
    #[test]
    fn a_failure_s_heading_without_its_program_s_is_its_failing_program_s() {
        let read = read(
            "---- a::b stdout ----\n\
             error: test failed: /w/out/released-0123456789abcdef of atomos-cli ended with status 101\n\
             FAILED: a check\n",
        );
        assert_eq!(read.programs[0].path, "/w/out/released-0123456789abcdef");
        assert_eq!(
            read.tests,
            [Ran {
                program: 0,
                name: "a::b".to_owned(),
                came: Came::Failed {
                    site: None,
                    message: None
                },
                libtest: true,
                property: false,
            }]
        );
        assert_eq!(read.unnamed(), []);
    }

    /// Verifies: REQ-CI-602. Technique: equivalence partitioning of the
    /// order a failure is said in -- its panic before its result line, as
    /// a program's output interleaved by `--nocapture` gives it. Oracle:
    /// the reader's rule that a failure's heading and its result line said
    /// of one test are one failure, its cause kept.
    #[test]
    fn a_panic_said_before_its_result_line_keeps_its_cause() {
        let read = read(
            "     Running /w/deps/t-01\n\
             ---- a::b stdout ----\n\
             thread 'a::b' (3) panicked at src/a.rs:1:2:\n\
             boom\n\
             test a::b ... FAILED\n\
             error: test failed: /w/deps/t-01 of atomos-a ended with status 101\n",
        );
        assert_eq!(
            read.tests,
            [Ran {
                program: 0,
                name: "a::b".to_owned(),
                came: Came::Failed {
                    site: Some("src/a.rs:1:2".to_owned()),
                    message: Some("boom".to_owned())
                },
                libtest: true,
                property: false,
            }]
        );
    }

    /// Verifies: REQ-CI-602. Technique: equivalence partitioning of the
    /// lines that look like results and are not: an unknown result, a
    /// `Running` line not indented as cargo writes it, a panic in no
    /// failure's section, a heading with no panic before the next.
    /// Oracle: libtest's line forms; a program's own output is passed
    /// over.
    #[test]
    fn lines_that_only_look_like_results_are_passed_over() {
        let read = read(
            "Running not cargo's\n\
             test x ... maybe\n\
             test  ... ok\n\
             ---- quiet stdout ----\n\
             ---- loud stdout ----\n\
             thread 'loud' panicked at src/a.rs:1:2:\n\
             \n\
             ---- after stdout ----\n\
             failures:\n\
             thread 'after' panicked at src/b.rs:3:4:\n\
             boom\n",
        );
        assert_eq!(read.programs, []);
        // No program ran them: they are passed over.
        assert_eq!(read.tests, []);
        let headed = super::read(
            "     Running /w/deps/t-01\n\
             ---- quiet stdout ----\n\
             ---- loud stdout ----\n\
             thread 'loud' panicked at src/a.rs:1:2:\n\
             \n\
             test quiet ... FAILED\n",
        );
        let mut tests = headed.tests.clone();
        tests.sort_by(|a, b| a.name.cmp(&b.name));
        assert_eq!(
            tests
                .iter()
                .map(|test| (test.name.as_str(), test.came.clone()))
                .collect::<Vec<_>>(),
            [
                (
                    "loud",
                    Came::Failed {
                        site: Some("src/a.rs:1:2".to_owned()),
                        message: None
                    }
                ),
                (
                    "quiet",
                    Came::Failed {
                        site: None,
                        message: None
                    }
                ),
            ]
        );
    }

    /// Verifies: REQ-CI-603. Technique: equivalence partitioning of what
    /// a stage says besides its tests -- a coloured finding, its count, a
    /// program past its deadline, one not started, a property's failure.
    /// Oracle: `ci/legacy.sh`'s `fail` and closing count, the runner's
    /// lines for a hung program, proptest's report.
    #[test]
    fn a_stage_s_count_its_cut_programs_and_a_property_s_failure_are_read() {
        let read = read(
            "\x20    Running /w/deps/t-01\n\
             ---- p stdout ----\n\
             thread 'p' (1) panicked at src/a.rs:1:2:\n\
             Test failed: x; minimal failing input: 3\n\
             error: test failed: /w/deps/t-01 of c ended with status 101\n\
             \x1b[31m  FAIL  \x1b[0m  t failed\n\
             DEADLINE: /w/deps/u-02 ran past 300 s\n\
             \x1b[31m  2 finding(s) in stage affected\x1b[0m\n",
        );
        assert_eq!(read.findings, [true]);
        assert_eq!(read.counted, Some(2));
        assert!(read.cut_short);
        assert!(read.tests[0].property);
        let unstarted =
            super::read("(not started: the run was ended first)\n  x finding(s) in stage a\n");
        assert!(unstarted.cut_short);
        assert_eq!(unstarted.counted, None);
        assert!(
            unstarted.not_started.is_empty(),
            "no program's heading before it"
        );
    }

    /// Verifies: REQ-CI-6193. Technique: equivalence partitioning of the
    /// programs of a step cut short -- one that ran and printed the
    /// runner's words among its own, one past its deadline, two the run
    /// never started. Oracle: the runner's lines, `     Running <program>`
    /// and `(not started: ...)` right under it, for each program it never
    /// started.
    #[test]
    fn each_program_the_run_never_started_is_read_as_not_started() {
        let read = read(
            "\x20    Running /w/deps/model-01\n\
             test every_rule ... ok\n\
             (not started: the run was ended first)\n\
             test says_the_runner ... ok\n\
             \x20    Running /w/deps/model-02\n\
             test has_run ... ok\n\
             DEADLINE: tests ran past its deadline of 1800 s (never measured here), still running long\n\
             \x20    Running /w/deps/oracle-03\n\
             (not started: the run was ended first)\n\
             \x20    Running /w/deps/oracle-04\n\
             (not started: the run was ended first)\n",
        );
        let named: Vec<&str> = read
            .not_started
            .iter()
            .map(|&at| read.programs[at].path.as_str())
            .collect();
        assert_eq!(named, ["/w/deps/oracle-03", "/w/deps/oracle-04"]);
        assert!(read.cut_short);
        assert_eq!(read.tests.len(), 3, "no test of a program not started");
    }

    /// Verifies: REQ-CI-447, REQ-CI-602. Technique: equivalence
    /// partitioning over the harnesses' line forms, the cases the shell
    /// era's reader held. Oracle: the failed tests each harness's
    /// documented lines name, and none for a test that passed or a word
    /// that is no result.
    #[test]
    fn a_result_on_a_line_of_its_own_is_its_test_s() {
        let failed = |text: &str| {
            let read = read(&format!(
                "     Running /w/deps/window-0123456789abcdef\n{text}"
            ));
            read.tests
                .into_iter()
                .filter(|test| matches!(test.came, Came::Failed { .. }))
                .map(|test| test.name)
                .collect::<Vec<_>>()
        };
        assert_eq!(failed("test a::b ... ok\ntest a::c ... FAILED\n"), ["a::c"]);
        // libtest's names padded on one thread.
        assert_eq!(
            failed("test a::b          ... ok\ntest a::padded     ... FAILED\n"),
            ["a::padded"]
        );
        assert_eq!(failed("---- a::c stdout ----\nthread panicked\n"), ["a::c"]);
        // The Desktop's harness: the result on a line after the test's own.
        assert_eq!(
            failed(
                "test one_window            ... \nthread 'main' panicked\nFAILED\ntest two ... ok\n"
            ),
            ["one_window"]
        );
        // One that passed, and a FAILED of a program's own after it.
        assert_eq!(failed("test one ... \nok\nFAILED\n"), Vec::<String>::new());
        assert_eq!(failed("test one ... ok\nFAILED\n"), Vec::<String>::new());
        // A test whose name says FAILED, and passed.
        assert_eq!(failed("test says_FAILED ... ok\n"), Vec::<String>::new());
        assert_eq!(
            failed("FAILED: what goes in is what the program sees\n"),
            ["what goes in is what the program sees"]
        );
        let ignored = read("     Running /w/deps/window-0123456789abcdef\ntest a ... \nignored\n");
        assert_eq!(ignored.tests[0].came, Came::Ignored);
    }

    /// Verifies: REQ-CI-602. Technique: equivalence partitioning over what
    /// the atomos Desktop's harness writes of a failed test -- its own output
    /// on its name's line and after it, its panic before its result, the
    /// panic of its target's `main` after every result -- and of one that
    /// passed after it. Oracle: the Camera's window program's own log as
    /// the coverage stage kept it (2026-12-25), whose cause the flakes stage
    /// read as `-: -`.
    #[test]
    fn a_desktop_test_s_panic_before_its_result_is_its_cause() {
        let failed = read(
            "     Running /w/build/atomos-camera/0123abcd/out/window-fedcba9876543210\n\
             test through_pipewire              ... <5>the microphones cannot be listed\n\
             <6>the window's state: viewing\n\
             \n\
             thread 'main' (2580247) panicked at crates/atomos-camera/tests/window/pipewire.rs:104:5:\n\
             the camera's source left the daemon was found only when the wait's bound woke it\n\
             note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n\
             FAILED\n\
             test after                         ... <6>the window's state: opening\n\
             ok\n\
             \n\
             failures:\n\
             \n\
             ---- through_pipewire ----\n\
             test panicked: the camera's source left the daemon was found only when the wait's bound woke it\n\
             \n\
             test result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out\n\
             \n\
             thread 'main' (2580097) panicked at crates/atomos-camera/tests/window.rs:71:33:\n\
             FAILED: through_pipewire\n\
             error: test failed: /w/build/atomos-camera/0123abcd/out/window-fedcba9876543210 of atomos-camera ended with status 101\n",
        );
        let mut came: Vec<(&str, Came)> = failed
            .tests
            .iter()
            .map(|test| (test.name.as_str(), test.came.clone()))
            .collect();
        came.sort_by(|a, b| a.0.cmp(b.0));
        assert_eq!(
            came,
            [
                ("after", Came::Passed),
                (
                    "through_pipewire",
                    Came::Failed {
                        site: Some(
                            "crates/atomos-camera/tests/window/pipewire.rs:104:5".to_owned()
                        ),
                        message: Some(
                            "the camera's source left the daemon was found only when the wait's \
                             bound woke it"
                                .to_owned()
                        ),
                    }
                ),
            ]
        );
        // A result said on the name's line is a result line's, and a panic
        // of a test that passed after all is no cause.
        let passed = read(
            "     Running /w/deps/window-0123456789abcdef\n\
             test a ... ok\n\
             test b ... <6>said\n\
             thread 'main' (1) panicked at src/b.rs:1:2:\n\
             caught by the test\n\
             ok\n",
        );
        let mut came: Vec<(&str, Came)> = passed
            .tests
            .iter()
            .map(|test| (test.name.as_str(), test.came.clone()))
            .collect();
        came.sort_by(|a, b| a.0.cmp(b.0));
        assert_eq!(came, [("a", Came::Passed), ("b", Came::Passed)]);
    }

    /// Verifies: REQ-CI-448. Technique: equivalence partitioning over the
    /// ways a program is cut off, the cases the shell era's reader held.
    /// Oracle: the test still running is the last opened without a result,
    /// or the last libtest said ran a minute on; none where every test
    /// ended.
    #[test]
    fn the_test_a_program_was_cut_off_in_is_named() {
        assert_eq!(
            super::cut_off("test a ... ok\ntest b ... \n").as_deref(),
            Some("b")
        );
        assert_eq!(
            super::cut_off("test a           ... \nok\ntest b           ... \n").as_deref(),
            Some("b")
        );
        assert_eq!(
            super::cut_off("test a ... ok\ntest b - should panic ... \n").as_deref(),
            Some("b")
        );
        assert_eq!(
            super::cut_off(
                "test a ... ok\ntest b has been running for over 60 seconds\n\
                 test c has been running for over 60 seconds\ntest c ... ok\n"
            )
            .as_deref(),
            Some("b")
        );
        assert_eq!(super::cut_off("test a ... ok\ntest b ... FAILED\n"), None);
        // A result with no test opened before it, and a line that is none
        // of libtest's, name nothing.
        assert_eq!(
            super::cut_off("running 2 tests\nok\ntest b ... \n").as_deref(),
            Some("b")
        );
        assert_eq!(super::cut_off("running 1 test\nok\n"), None);
        assert_eq!(super::cut_off("test a - should panic ... ok\n"), None);
        assert_eq!(super::cut_off(""), None);
    }

    /// The failed tests `read` names, each with how it came out, by name.
    fn failures(read: &super::Read) -> Vec<(String, Came)> {
        let mut failed: Vec<(String, Came)> = read
            .tests
            .iter()
            .filter(|test| matches!(test.came, Came::Failed { .. }))
            .map(|test| (test.name.clone(), test.came.clone()))
            .collect();
        failed.sort_by(|a, b| a.0.cmp(&b.0));
        failed
    }

    /// Verifies: REQ-CI-606, REQ-CI-602. Technique: equivalence
    /// partitioning of where a line stands in libtest's frames -- the
    /// program's own run before, inside and after a child's run a test
    /// started, two children's runs overlapping, a child's failures with
    /// their headings, a failed test's printed output holding result
    /// lines and a child's run, libtest-mimic's heading form before the
    /// run's `failures:`. Oracle: libtest's frame grammar as the module
    /// states it -- the program's own failures are read, its children's
    /// and what a failed test printed are not.
    #[test]
    fn a_child_s_run_and_a_failed_test_s_printed_output_are_no_test_of_the_program() {
        let read = read(
            "     Running /w/deps/t-01\n\
             \n\
             running 4 tests\n\
             test own_before ... FAILED\n\
             running 2 tests\n\
             test own_inside_a ... ok\n\
             running 1 test\n\
             test child_b ... FAILED\n\
             test child_a ... FAILED\n\
             \n\
             failures:\n\
             \n\
             ---- child_a stdout ----\n\
             thread 'child_a' (5) panicked at src/child.rs:1:1:\n\
             the child's\n\
             FAILED: a check of the child's\n\
             \n\
             failures:\n\
             \x20   child_a\n\
             \n\
             test result: FAILED. 0 passed; 1 failed\n\
             test result: FAILED. 0 passed; 1 failed\n\
             ---- no_heading_before_the_run_s_failures ----\n\
             test own_passed ... ok\n\
             test own_after ... ok\n\
             \n\
             failures:\n\
             \n\
             ---- own_before stdout ----\n\
             a line it printed\n\
             test printed_by_it ... FAILED\n\
             FAILED: printed by it too\n\
             running 1 test\n\
             failures:\n\
             ---- in_its_child_s_failures stdout ----\n\
             thread 'printed_by_it' (6) panicked at src/child.rs:2:2:\n\
             test result: FAILED. 0 passed; 1 failed\n\
             thread 'own_before' (7) panicked at src/own.rs:3:4:\n\
             the program's own\n\
             ---- own_second stdout ----\n\
             what it printed\n\
             \n\
             failures:\n\
             \x20   own_before\n\
             \x20   own_second\n\
             \n\
             test result: FAILED. 2 passed; 2 failed\n\
             error: test failed: /w/deps/t-01 of atomos-a ended with status 101\n",
        );
        assert_eq!(
            failures(&read),
            [
                (
                    "own_before".to_owned(),
                    Came::Failed {
                        site: Some("src/own.rs:3:4".to_owned()),
                        message: Some("the program's own".to_owned()),
                    }
                ),
                (
                    "own_second".to_owned(),
                    Came::Failed {
                        site: None,
                        message: None
                    }
                ),
            ]
        );
        let mut passed: Vec<&str> = read
            .tests
            .iter()
            .filter(|test| test.came == Came::Passed)
            .map(|test| test.name.as_str())
            .collect();
        passed.sort_unstable();
        // `own_inside_a` was said while a child's run was open: it is
        // passed over with the child's word, the program's failures being
        // read from their headings after every child ended.
        assert_eq!(passed, ["own_after", "own_passed"]);
        assert_eq!(read.unnamed(), []);
    }

    /// Verifies: REQ-CI-606. Technique: equivalence partitioning of a line
    /// of libtest-mimic's heading form -- in a libtest run's printed
    /// output, of a name of several words, in a libtest-mimic run, before
    /// a libtest run's first heading. Oracle: each harness's failures as
    /// it writes them -- libtest heads a failure `---- <name> stdout ----`
    /// and libtest-mimic `---- <name> ----`, a test's name one word; a line
    /// a test printed is no heading, and does not end its panic's search.
    #[test]
    fn libtest_mimic_s_heading_is_read_only_where_libtest_mimic_writes_it() {
        let libtest = read(
            "     Running /w/deps/t-01\n\
             running 2 tests\n\
             \n\
             failures:\n\
             \n\
             ---- a stdout ----\n\
             ---- printed_by_a ----\n\
             thread 'a' (1) panicked at src/a.rs:1:2:\n\
             boom\n\
             ---- b stdout ----\n\
             \n\
             failures:\n\
             ---- after_the_list ----\n\
             \n\
             test result: FAILED. 0 passed; 2 failed\n",
        );
        assert_eq!(
            failures(&libtest),
            [
                (
                    "a".to_owned(),
                    Came::Failed {
                        site: Some("src/a.rs:1:2".to_owned()),
                        message: Some("boom".to_owned()),
                    }
                ),
                (
                    "b".to_owned(),
                    Came::Failed {
                        site: None,
                        message: None
                    }
                ),
            ]
        );
        let mimic = read(
            "     Running /w/deps/t-01\n\
             running 2 tests\n\
             \n\
             failures:\n\
             \n\
             ---- a summary of the run ----\n\
             ---- c ----\n\
             what libtest-mimic says of it\n\
             ---- d ----\n\
             \n\
             test result: FAILED. 0 passed; 2 failed\n",
        );
        assert_eq!(
            failures(&mimic)
                .into_iter()
                .map(|(name, _)| name)
                .collect::<Vec<_>>(),
            ["c", "d"]
        );
    }

    /// Verifies: REQ-CI-606, REQ-CI-653. Technique: fault injection -- a
    /// test's child that ends before its `test result:`, leaving its run
    /// open, and the program aborted after it. Oracle: the runner's lines
    /// are the runner's wherever they stand: the program's failure stands,
    /// unnamed where no failure of its own was read, and the next program
    /// is read whole.
    #[test]
    fn a_child_s_run_left_open_hides_no_failed_program_and_no_program_after_it() {
        let read = read(
            "     Running /w/deps/t-01\n\
             running 2 tests\n\
             running 3 tests\n\
             test child ... ok\n\
             test own ... FAILED\n\
             error: test failed: /w/deps/t-01 of atomos-a ended with status 134\n\
             \x20    Running /w/deps/u-02\n\
             running 1 test\n\
             test after ... FAILED\n\
             \n\
             failures:\n\
             \n\
             ---- after stdout ----\n\
             thread 'after' (8) panicked at src/after.rs:1:2:\n\
             boom\n\
             \n\
             failures:\n\
             \x20   after\n\
             \n\
             test result: FAILED. 0 passed; 1 failed\n\
             error: test failed: /w/deps/u-02 of atomos-a ended with status 101\n",
        );
        assert_eq!(read.unnamed(), [(0, "ended with status 134")]);
        assert_eq!(
            failures(&read),
            [(
                "after".to_owned(),
                Came::Failed {
                    site: Some("src/after.rs:1:2".to_owned()),
                    message: Some("boom".to_owned()),
                }
            )]
        );
        assert_eq!(read.tests[0].program, 1);
    }

    /// Verifies: REQ-CI-606, REQ-CI-653. Technique: fault injection -- a
    /// test's child that leaves its run open, the program's own run going
    /// on to its end; and a child's run that ended, the program said a test
    /// after it and was aborted. Oracle: libtest's and libtest-mimic's run
    /// ends with the failures it listed, `failures:` and a name a line
    /// before its `test result:` -- the open run's program names its own
    /// failures by that list, each with its heading's cause, and stands
    /// unnamed beside them; a child's list followed by a test of the
    /// program's is no end of the program's run, and names nothing.
    #[test]
    fn a_run_left_open_names_the_failures_the_program_s_run_listed_last() {
        let read = read(
            "     Running /w/deps/t-01\n\
             running 3 tests\n\
             test own_passed ... ok\n\
             running 2 tests\n\
             test child_a ... ok\n\
             test own_failed ... FAILED\n\
             test own_property ... FAILED\n\
             \n\
             failures:\n\
             \n\
             ---- own_failed stdout ----\n\
             thread 'own_failed' (3) panicked at src/own.rs:4:5:\n\
             the program's own\n\
             \n\
             ---- own_property stdout ----\n\
             thread 'own_property' (4) panicked at src/own.rs:9:1:\n\
             Test failed: no; minimal failing input: x = 0\n\
             \n\
             failures:\n\
             \x20   own_failed\n\
             \x20   own_property\n\
             \n\
             test result: FAILED. 1 passed; 2 failed\n\
             error: test failed: /w/deps/t-01 of atomos-a ended with status 101\n\
             \x20    Running /w/deps/u-02\n\
             running 2 tests\n\
             running 1 test\n\
             test child_b ... FAILED\n\
             \n\
             failures:\n\
             \x20   child_b\n\
             \n\
             test result: FAILED. 0 passed; 1 failed\n\
             test own_c ... ok\n\
             error: test failed: /w/deps/u-02 of atomos-a ended with status 134\n",
        );
        assert_eq!(
            failures(&read),
            [
                (
                    "own_failed".to_owned(),
                    Came::Failed {
                        site: Some("src/own.rs:4:5".to_owned()),
                        message: Some("the program's own".to_owned()),
                    }
                ),
                (
                    "own_property".to_owned(),
                    Came::Failed {
                        site: Some("src/own.rs:9:1".to_owned()),
                        message: Some("Test failed: no; minimal failing input: x = 0".to_owned()),
                    }
                ),
            ]
        );
        let of = |name: &str| {
            read.tests
                .iter()
                .find(|test| test.name == name)
                .map(|test| (test.program, test.libtest, test.property))
        };
        assert_eq!(of("own_failed"), Some((0, true, false)));
        assert_eq!(of("own_property"), Some((0, true, true)));
        assert_eq!(of("own_c").map(|(program, _, _)| program), Some(1));
        assert_eq!(
            read.unnamed(),
            [(0, "ended with status 101"), (1, "ended with status 134")]
        );
    }

    /// Verifies: REQ-CI-606. Technique: equivalence partitioning of what
    /// stands before a program's failure's line -- a list under `failures:`
    /// before the last `test result:`, the runner's words after it; names
    /// under no `failures:`; a line of another kind between the list and
    /// the result; a test said after the result; no result at all; two
    /// runs' ends after the last test said; one before a test said and one
    /// after. Oracle: libtest's end of a run -- only a list under
    /// `failures:` directly before a run's result, no test said after it,
    /// names failures, and of the ends that could be the program's every
    /// one is read, none chosen (the coordinator's ruling on R76-7).
    #[test]
    fn only_the_list_a_run_ends_with_names_its_failures() {
        let names = |text: &str| -> Vec<String> {
            listed_last(&text.lines().collect::<Vec<_>>())
                .into_iter()
                .map(|(name, _, _)| name.to_owned())
                .collect()
        };
        assert_eq!(
            names(
                "failures:\n    a\n    b\n\ntest result: FAILED. 0 passed; 2 failed\n\
                 the program's last words\n"
            ),
            ["a", "b"]
        );
        let none: [String; 0] = [];
        assert_eq!(
            names("    a\n\ntest result: FAILED. 0 passed; 1 failed\n"),
            none
        );
        assert_eq!(
            names("failures:\n    a\nwhat a test printed\n\ntest result: FAILED.\n"),
            none
        );
        assert_eq!(
            names("failures:\n    a\n\ntest result: FAILED.\ntest c ... ok\n"),
            none
        );
        assert_eq!(names("failures:\n    a\n"), none);
        // Two runs' ends after the last test said: either could be the
        // program's, so both are read, a name both list once.
        assert_eq!(
            names(
                "test child ... FAILED\n\nfailures:\n    child\n    twice\n\ntest result: FAILED.\n\n\
                 failures:\n    own\n    twice\n\ntest result: FAILED.\n"
            ),
            ["child", "twice", "own"]
        );
        // A run's end before a test said is no end of the program's run.
        assert_eq!(
            names(
                "failures:\n    early\n\ntest result: FAILED.\ntest later ... ok\n\n\
                 failures:\n    late\n\ntest result: FAILED.\n"
            ),
            ["late"]
        );
    }

    /// Verifies: REQ-CI-602. Technique: equivalence partitioning of the
    /// names a result line writes -- padded on one thread, a `should_panic`
    /// test's, a doc test's that must not compile, one only compiled.
    /// Oracle: libtest's formatter, which writes ` - <mode>` after a name
    /// its heading and its listing write bare: one failure is one test.
    #[test]
    fn a_name_is_read_bare_as_its_heading_and_its_listing_say_it() {
        let read = read(
            "     Running /w/deps/t-01\n\
             running 4 tests\n\
             test a::padded            ... FAILED\n\
             test a::panics - should panic ... FAILED\n\
             test src/lib.rs - Kind (line 5) - compile fail ... FAILED\n\
             test src/lib.rs - Run (line 9) - compile ... ok\n\
             \n\
             failures:\n\
             \n\
             ---- a::padded stdout ----\n\
             ---- a::panics stdout ----\n\
             note: test did not panic as expected\n\
             ---- src/lib.rs - Kind (line 5) stdout ----\n\
             Test compiled successfully, but it's marked `compile_fail`.\n\
             \n\
             test result: FAILED. 1 passed; 3 failed\n",
        );
        let mut names: Vec<(&str, bool)> = read
            .tests
            .iter()
            .map(|test| (test.name.as_str(), matches!(test.came, Came::Failed { .. })))
            .collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                ("a::padded", true),
                ("a::panics", true),
                ("src/lib.rs - Kind (line 5)", true),
                ("src/lib.rs - Run (line 9)", false),
            ]
        );
    }

    /// A log of three programs whose tests failed in each form libtest and
    /// the harnesses say a failure in, a child's run among them.
    const SAID: &str = "     Running /w/deps/t-01\n\
             running 3 tests\n\
             a line before the first\n\
             test first ... FAILED\n\
             test passes ... ok\n\
             test second ... FAILED\n\
             \n\
             failures:\n\
             \n\
             ---- second stdout ----\n\
             thread 'second' (8) panicked at src/a.rs:1:2:\n\
             boom\n\
             ---- unlisted stdout ----\n\
             test unlisted_inner ... FAILED\n\
             \n\
             failures:\n\
             \x20   first\n\
             \x20   second\n\
             \n\
             test result: FAILED. 1 passed; 2 failed\n\
             \x20    Running /w/deps/u-02\n\
             running 2 tests\n\
             test opened ...\x20\n\
             it printed this\n\
             FAILED\n\
             test mimicked ... FAILED\n\
             \n\
             failures:\n\
             \n\
             ---- mimicked ----\n\
             what libtest-mimic printed\n\
             \n\
             failures:\n\
             \x20   opened\n\
             \x20   mimicked\n\
             \n\
             test result: FAILED. 0 passed; 2 failed\n\
             \x20    Running /w/deps/v-03\n\
             running 2 tests\n\
             running 1 test\n\
             test child_fails ... FAILED\n\
             test result: FAILED. 0 passed; 1 failed\n\
             test parent ... FAILED\n\
             test sibling ... FAILED\n\
             \n\
             failures:\n\
             \n\
             ---- sibling stdout ----\n\
             running 1 test\n\
             test grandchild ... FAILED\n\
             test result: FAILED. 0 passed; 1 failed\n\
             printed after the child\n\
             \n\
             failures:\n\
             \x20   parent\n\
             \x20   sibling\n\
             \n\
             test result: FAILED. 0 passed; 2 failed\n";

    /// Verifies: REQ-CI-6236. Technique: equivalence partitioning of the
    /// forms a failed test is said in -- its result on its line with what
    /// it printed before it, under libtest's heading, under libtest-mimic's
    /// after the run's `failures:`, its result on a line of its own after
    /// the line that opened it -- of what ends what is said of it -- a
    /// result, a run's opening, the runner's heading -- and of a child's
    /// run, in the stream and under its test's heading, whose failures are
    /// no test of the program's (the breaker: a child's failure said as one
    /// of the program's); a heading no result named. Oracle: libtest's and
    /// the harnesses' line forms -- each failed test the reading names, and
    /// no other, said once with its span.
    #[test]
    fn every_failed_test_is_read_with_what_was_said_of_it() {
        let said = |program: usize, name: &str, said: &str| FailedTest {
            program,
            name: name.to_owned(),
            said: said.to_owned(),
        };
        let read = read(SAID);
        assert_eq!(
            read.said,
            [
                said(0, "first", "a line before the first"),
                said(
                    0,
                    "second",
                    "thread 'second' (8) panicked at src/a.rs:1:2:\nboom"
                ),
                said(0, "unlisted", "test unlisted_inner ... FAILED\n"),
                said(1, "mimicked", "what libtest-mimic printed\n"),
                said(1, "opened", "test opened ... \nit printed this"),
                said(
                    2,
                    "parent",
                    "running 1 test\ntest child_fails ... FAILED\ntest result: FAILED. 0 passed; \
                     1 failed"
                ),
                said(
                    2,
                    "sibling",
                    "running 1 test\ntest grandchild ... FAILED\ntest result: FAILED. 0 passed; \
                     1 failed\nprinted after the child\n"
                ),
            ]
        );
        // Each failed test of the reading, and no other, is said; the
        // breaker: a child's failure read as the program's would be one.
        let failed: Vec<(usize, &str)> = read
            .tests
            .iter()
            .filter(|test| matches!(test.came, Came::Failed { .. }))
            .map(|test| (test.program, test.name.as_str()))
            .collect();
        let said: Vec<(usize, &str)> = read
            .said
            .iter()
            .map(|said| (said.program, said.name.as_str()))
            .collect();
        assert_eq!(said, failed);
        assert!(!failed.iter().any(|(_, name)| name.contains("child")));
    }

    /// Verifies: REQ-CI-6236. Technique: equivalence partitioning of the
    /// result that closes a span -- a pass, then a failure the run's
    /// heading names of the same test. Oracle: what is said of a failure is
    /// what its failing word closes; a passing result's span is kept for no
    /// test (the breaker: kept, it would lead the failure's text).
    #[test]
    fn a_span_a_passing_result_closes_is_said_of_no_failure() {
        let read = read(
            "     Running /w/deps/t-01\n\
             running 1 test\n\
             printed before it passed\n\
             test again ... ok\n\
             \n\
             failures:\n\
             \n\
             ---- again stdout ----\n\
             boom\n\
             \n\
             failures:\n\
             \x20   again\n\
             \n\
             test result: FAILED. 0 passed; 1 failed\n",
        );
        assert_eq!(
            read.said,
            [FailedTest {
                program: 0,
                name: "again".to_owned(),
                said: "boom\n".to_owned(),
            }]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-602. Technique: property over arbitrary text
        /// (robustness): whatever a program prints, the log is read, and
        /// every test read names a program the log named. Oracle: the
        /// invariant itself.
        #[test]
        fn any_log_is_read_and_its_tests_name_its_programs(text in "(?s).{0,600}") {
            let read = read(&text);
            for test in &read.tests {
                prop_assert!(test.program < read.programs.len());
            }
            for (program, _) in &read.failed {
                prop_assert!(*program < read.programs.len());
            }
        }

        /// Verifies: REQ-CI-6236. Technique: property over arbitrary text
        /// (robustness): whatever a program prints, its failed tests are
        /// read, each named. Oracle: the invariant itself.
        #[test]
        fn any_output_s_failed_tests_are_read_each_named(text in "(?s).{0,600}") {
            let read = read(&text);
            for failed in &read.said {
                prop_assert!(!failed.name.is_empty());
                prop_assert!(failed.program < read.programs.len());
            }
        }

        /// Verifies: REQ-CI-602. Technique: metamorphic -- a program's own
        /// output lines put between a test's result lines change nothing
        /// that is read. Oracle: the log read without them.
        #[test]
        fn a_program_s_own_output_changes_nothing_read(noise in "[a-z ]{0,40}") {
            let plain = read(LOG);
            let noisy = read(&LOG.replace("running 2 tests\n", &format!("running 2 tests\n{noise}\n")));
            prop_assert_eq!(plain, noisy);
        }
    }
}
