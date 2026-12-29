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
//! What a failed test printed is its own: the lines of its captured output
//! -- from its heading, `---- <name> stdout ----` (atomos-test-harness's
//! `---- <name> ----`), to libtest's list of its program's failures that
//! names it, or before that to the heading of the next test its program
//! failed -- are its message alone, never a program, a run, a result or a
//! finding of the log, whatever they say: a test that prints a whole log
//! of cargo's, its programs and their failures, has failed once. Where its
//! program lists no failure naming it before it ends, the heading stands
//! alone. And a program is the run's only where the run started it: read
//! against the programs the run recorded ([`super::starts`]), a heading of
//! any other is the running program's output, and a failure of any other
//! is refused -- said in [`Read::refused`], none of the failed programs.

use std::collections::{BTreeMap, BTreeSet};

/// How many lines after a failed test's heading its panic is looked for
/// where the end of its output is not known: libtest prints the panic
/// first, a test's own output before it at most a few screens.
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
    /// Every program the log says was not started -- the run ended first,
    /// at a red or past a bound, while it waited behind others: an index
    /// into [`Read::programs`]. None of its tests ran, so none passed.
    pub not_started: Vec<usize>,
    /// The failures' lines, as the log says them, of the programs the run
    /// did not start, each program's first, in the order first said: a
    /// test's output -- a fixture's, a child cargo it ran -- refused as the
    /// reader's finding, never counted as a program that failed
    /// ([`super::starts`]).
    pub refused: Vec<String>,
}

impl Read {
    /// The programs that failed and named no test that failed in them: an
    /// abort, a signal, a test harness that ended before its verdict.
    #[must_use]
    pub fn unnamed(&self) -> Vec<(usize, &str)> {
        self.failed
            .iter()
            .filter(|(program, _)| {
                !self.tests.iter().any(|test| {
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
    // libtest pads a name to the longest of its program's where it runs
    // its tests on one thread: the padding is no part of it.
    let name = name.trim_end();
    let came = result_said(result)?;
    (!name.is_empty()).then_some((name, came))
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
    let name = name.trim();
    let name = name.strip_suffix(" - should panic").unwrap_or(name).trim();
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
            let name = name.strip_suffix(" - should panic").unwrap_or(name).trim();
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
fn heading(line: &str) -> Option<&str> {
    line.starts_with(' ')
        .then(|| line.trim_start().strip_prefix("Running "))
        .flatten()
        .map(str::trim)
}

/// The programs the headings of the log `text` name, `     Running
/// <program>`, in order.
pub(crate) fn headed(text: &str) -> impl Iterator<Item = &str> {
    text.lines().filter_map(heading)
}

/// The log `text` read, every program it names taken as one the run
/// started: a log of one program's, or one whose run recorded no start.
#[must_use]
pub fn read(text: &str) -> Read {
    reading(text, None)
}

/// The log `text` read against `started`, the programs the run started, by
/// their files, as the test programs' runner recorded them
/// ([`super::starts`]): a heading of a program not among them is a test's
/// output, read as the program running then said it, and a failure's line
/// naming one is refused ([`Read::refused`]).
#[must_use]
pub(crate) fn read_started(text: &str, started: &BTreeSet<String>) -> Read {
    reading(text, Some(started))
}

/// The log `text` read, against `started` where the run's programs are
/// known.
fn reading(text: &str, started: Option<&BTreeSet<String>>) -> Read {
    let lines: Vec<&str> = text.lines().collect();
    let mut reading = Reading {
        started,
        ..Reading::default()
    };
    let mut index = 0;
    let mut failed_since = false;
    // The test whose result comes on a line of its own, after what it
    // printed, and the first panic it printed: its site and message.
    let mut open: Option<String> = None;
    let mut panicked: Option<(String, Option<String>)> = None;
    while index < lines.len() {
        let line = lines[index];
        let shown = plain(line);
        if let Some(name) = opened(line) {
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
            reading.said(&name, came);
        } else if open.is_some()
            && panicked.is_none()
            && let Some(site) = panic_site(line)
        {
            panicked = Some((site.to_owned(), message_after(&lines[index + 1..])));
        } else if shown.starts_with("  FAIL  ") {
            reading.read.findings.push(failed_since);
            failed_since = false;
        } else if let Some(count) = counted_line(&shown) {
            reading.read.counted = Some(count);
        } else if line.starts_with("DEADLINE") {
            reading.read.cut_short = true;
        } else if line.starts_with("(not started") {
            reading.read.cut_short = true;
            // The runner says it on the line right after the program's own
            // heading, of a program the run started; the same words further
            // on, or under another's heading, are a test's output.
            if let Some(at) = reading.current
                && index > 0
                && heading(lines[index - 1]).is_some_and(|program| reading.runs(program))
                && !reading.read.not_started.contains(&at)
            {
                reading.read.not_started.push(at);
            }
        } else if line.trim_start().starts_with("Running ") {
            if let Some(program) = heading(line)
                && reading.runs(program)
            {
                // What the program before said of its tests is all it said.
                reading.flush();
                reading.current = Some(reading.program(program));
                reading.section = Section::default();
            }
        } else if let Some((program, how)) = failure_line(line) {
            if reading.runs(program) {
                let at = reading.program(program);
                // What failed since the program's heading was its.
                reading.claim(at);
                reading.read.failed.push((at, how.to_owned()));
                reading.current = None;
                reading.section = Section::default();
                failed_since = true;
            } else {
                reading.refuse(program, line);
            }
        } else if let Some((name, came)) = result_line(line) {
            reading.said(name, came);
        } else if line == "failures:" {
            reading.section.failures = true;
        } else if line.starts_with("test result: ") {
            reading.section.failures = false;
        } else if let Some((name, libtest)) = test_heading(line) {
            if let Some(end) = reading.block(&lines, index, name, libtest) {
                // What it printed is its own, read as nothing else.
                if libtest {
                    let (site, message, property) = panic_in(&lines[index + 1..end], name);
                    reading.ran(name, Came::Failed { site, message }, !property);
                }
                reading.section.blocked.insert(name.to_owned());
                index = end;
                continue;
            }
            if libtest {
                let (site, message, property) = panic_after(&lines[index + 1..], name);
                // A property's failure is its input's, which a run by its
                // name draws anew: it is not run again.
                reading.ran(name, Came::Failed { site, message }, !property);
            }
        } else if let Some(check) = line.strip_prefix("FAILED: ") {
            reading.ran(
                check.trim(),
                Came::Failed {
                    site: None,
                    message: None,
                },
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

/// The test a failed test's heading names, and whether it is libtest's,
/// `---- <name> stdout ----`, or atomos-test-harness's, `---- <name> ----`.
fn test_heading(line: &str) -> Option<(&str, bool)> {
    let rest = line.strip_prefix("---- ")?;
    if let Some(name) = rest.strip_suffix(" stdout ----") {
        return Some((name, true));
    }
    rest.strip_suffix(" ----")
        .filter(|name| !name.is_empty())
        .map(|name| (name, false))
}

/// The names of libtest's list of a program's failures, the indented lines
/// `after` its `failures:`.
fn listed_after<'a>(after: &[&'a str]) -> BTreeSet<&'a str> {
    after
        .iter()
        .take_while(|line| line.starts_with("    "))
        .map(|line| line.trim())
        .collect()
}

/// The panic of the test `name` in the lines `after` its heading, before
/// the next heading: its site and its message's first line, and whether it
/// is a property's failure.
fn panic_after(after: &[&str], name: &str) -> (Option<String>, Option<String>, bool) {
    let section: Vec<&str> = after
        .iter()
        .take(PANIC_WITHIN)
        .take_while(|line| !line.starts_with("---- ") && **line != "failures:")
        .copied()
        .collect();
    panic_in(&section, name)
}

/// The panic of the test `name` in `said`, what it printed: its own
/// thread's first -- libtest names a test's thread by the test -- or, where
/// none is its thread's, the first; its site and its message's first line,
/// and whether it is a property's failure: proptest's message, `Test
/// failed: <why>.` and below it `minimal failing input: <input>`, or,
/// where no panic is found, the input said anywhere.
fn panic_in(said: &[&str], name: &str) -> (Option<String>, Option<String>, bool) {
    let shrunk = |lines: &[&str]| {
        lines
            .iter()
            .any(|line| line.contains("minimal failing input"))
    };
    let thread = format!("thread '{name}'");
    let panicked = |own: bool| {
        said.iter().position(|line| {
            panic_site(line).is_some() && (!own || line.starts_with(thread.as_str()))
        })
    };
    let Some(at) = panicked(true).or_else(|| panicked(false)) else {
        return (None, None, shrunk(said));
    };
    let after = &said[at + 1..];
    let property = after
        .first()
        .is_some_and(|first| first.starts_with("Test failed: "))
        && shrunk(after);
    (
        panic_site(said[at]).map(str::to_owned),
        message_after(after),
        property,
    )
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

/// What the program running has said of its tests since its heading, as far
/// as it tells where a failed test's captured output ends.
#[derive(Default)]
struct Section {
    /// Whether it said a test's result.
    results: bool,
    /// Whether libtest's failures have begun, `failures:` said after its
    /// results and before its count, `test result: ...`.
    failures: bool,
    /// The tests it said failed, by their results.
    failed: BTreeSet<String>,
    /// The tests whose captured output was read.
    blocked: BTreeSet<String>,
}

/// The log as far as it is read.
#[derive(Default)]
struct Reading<'a> {
    read: Read,
    /// The programs the run started, where they are known.
    started: Option<&'a BTreeSet<String>>,
    /// The program whose heading came last and that has not ended yet.
    current: Option<usize>,
    /// What that program said of its tests.
    section: Section,
    /// The tests said since the last program ended, by name: each with
    /// the program it ran in, where one was running.
    pending: BTreeMap<String, (Option<usize>, Came, bool)>,
}

impl Reading<'_> {
    /// Whether the program of file `path` is one the run started: any,
    /// where the run's programs are not known.
    fn runs(&self, path: &str) -> bool {
        self.started.is_none_or(|started| started.contains(path))
    }

    /// The failure's `line` of the program of file `path`, which the run
    /// did not start, refused: said once, with its text, never a program
    /// that failed. The tests said before it in no program running -- as the
    /// coverage stage cuts its log to the failures' lines -- were said of
    /// it, and go with it. Left (roadmap M0.600, until the test record of
    /// brief 02-testrecordlines replaces this reader): in a log so cut, a
    /// test of the run whose captured output printed that failure is
    /// indistinguishable from the printed one's and goes with it, its
    /// program then judged as one that failed naming no test.
    fn refuse(&mut self, path: &str, line: &str) {
        let said =
            |refused: &String| failure_line(refused).is_some_and(|(program, _)| program == path);
        if !self.read.refused.iter().any(said) {
            self.read.refused.push(line.to_owned());
        }
        self.pending.retain(|_, (program, _, _)| program.is_some());
    }

    /// The test `name` said by its result to have come out so.
    fn said(&mut self, name: &str, came: Came) {
        self.section.results = true;
        if matches!(came, Came::Failed { .. }) {
            self.section.failed.insert(name.to_owned());
        }
        self.ran(name, came, true);
    }

    /// Where the captured output of the test `name`, whose heading is the
    /// line `at` of `lines`, ends -- the index of the first line after it
    /// -- where the heading opens one: in a program running, before its
    /// results or among its failures (atomos-test-harness writes its
    /// heading among them alone), the output running to libtest's list of
    /// the program's failures that names the test, before the program's
    /// end, or before it to the heading of another test the program failed,
    /// by that list or by its results. None where it is a heading alone: no
    /// program running, as a log the coverage stage cut to its failures'
    /// lines keeps it, or no list of the program's naming the test.
    fn block(&self, lines: &[&str], at: usize, name: &str, libtest: bool) -> Option<usize> {
        self.current?;
        if !(self.section.failures || (libtest && !self.section.results)) {
            return None;
        }
        let rest = &lines[at + 1..];
        let until = rest
            .iter()
            .position(|line| self.ends_program(line))
            .unwrap_or(rest.len());
        let program = &rest[..until];
        let (listed, mut failed) = program.iter().enumerate().find_map(|(at, line)| {
            (*line == "failures:")
                .then(|| listed_after(&program[at + 1..]))
                .filter(|names| names.contains(name))
                .map(|names| (at, names))
        })?;
        failed.extend(self.section.failed.iter().map(String::as_str));
        let next = program[..listed].iter().position(|line| {
            test_heading(line).is_some_and(|(other, _)| {
                other != name && failed.contains(other) && !self.section.blocked.contains(other)
            })
        });
        Some(at + 1 + next.unwrap_or(listed))
    }

    /// Whether `line` ends the program running: its failure's line, or,
    /// where the run's programs are known, a failure's line or a heading of
    /// another the run started.
    fn ends_program(&self, line: &str) -> bool {
        let current = self.current.map(|at| self.read.programs[at].path.as_str());
        let started = |program: &str| {
            self.started
                .is_some_and(|started| started.contains(program))
        };
        if let Some((program, _)) = failure_line(line) {
            return Some(program) == current || started(program);
        }
        heading(line).is_some_and(|program| Some(program) != current && started(program))
    }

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

    /// The test `name` said to have come out so: a failure's heading and
    /// its result line said of one test are one failure, its cause kept.
    fn ran(&mut self, name: &str, came: Came, libtest: bool) {
        let current = self.current;
        let entry = self
            .pending
            .entry(name.to_owned())
            .or_insert_with(|| (current, came.clone(), libtest));
        entry.0 = entry.0.or(current);
        entry.2 = entry.2 && libtest;
        entry.1 = match (&entry.1, came) {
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

    /// The tests said since the last program ended given to the program
    /// `at`, which ended now: the coverage stage's log keeps only the
    /// failures' headings, with no program's heading before them.
    fn claim(&mut self, at: usize) {
        for (name, (program, came, libtest)) in std::mem::take(&mut self.pending) {
            self.read.tests.push(Ran {
                program: program.unwrap_or(at),
                name,
                came,
                libtest,
            });
        }
    }

    /// The tests said of a program given to it, where they ran in one;
    /// those said of none wait for a program's failure.
    fn flush(&mut self) {
        let mut waiting = BTreeMap::new();
        for (name, (program, came, libtest)) in std::mem::take(&mut self.pending) {
            match program {
                Some(program) => self.read.tests.push(Ran {
                    program,
                    name,
                    came,
                    libtest,
                }),
                None => {
                    waiting.insert(name, (None, came, libtest));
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
pub(crate) mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::*;

    use super::{Came, Program, Ran, read, read_started};

    /// A coverage stage's job log as the gate kept it, whose verdict named
    /// ten failed tests `closes` of programs no step started
    /// (tests/fixtures/verdict/coverage.source.txt).
    pub(crate) const KEPT_STAGE: &str =
        include_str!("../../tests/fixtures/verdict/coverage-legacy.log");

    /// The run that stage kept whole, as far as its verdict read the ten:
    /// atomos-ci's test programs among which tests/run.rs's printed its
    /// fixture's failing log as its own output, and atomos-files' window,
    /// the one red.
    pub(crate) const KEPT_WHOLE: &str =
        include_str!("../../tests/fixtures/verdict/coverage-failed-20261228T232717.log");

    /// The file the stage's log names the whole run by, below the
    /// repository.
    pub(crate) const KEPT_WHOLE_AT: &str = "target/coverage-failed-20261228T232717.log";

    /// The programs of [`KEPT_WHOLE`] the run recorded starting: file,
    /// package and target, a line each.
    pub(crate) const KEPT_STARTED: &str =
        include_str!("../../tests/fixtures/verdict/coverage-started.tsv");

    /// The files of [`KEPT_STARTED`].
    pub(crate) fn kept_started() -> BTreeSet<String> {
        KEPT_STARTED
            .lines()
            .filter_map(|line| line.split('\t').next())
            .map(str::to_owned)
            .collect()
    }

    /// A step's log of one program, as the test programs' runner writes
    /// it, whose test `outer::fails` failed printing its message alone,
    /// beside a test that passed and a second that failed, and the stage's
    /// finding of them (tests/fixtures/verdict/printed.source.txt).
    pub(crate) const PRINTED_NOTHING: &str =
        include_str!("../../tests/fixtures/verdict/a-failed-test-printed-nothing.log");

    /// [`PRINTED_NOTHING`], its test `outer::fails` printing a whole log of
    /// cargo's tests in its message -- a program, its results, a failure
    /// with its captured output and libtest's list, the runner's failure, a
    /// check of a `harness = false` target's, a deadline, a program not
    /// started, a stage's finding and count -- as a test of the CI that
    /// asserts on a fixture's run prints it.
    pub(crate) const PRINTED_A_LOG: &str =
        include_str!("../../tests/fixtures/verdict/a-failed-test-printed-a-log.log");

    /// The program of [`PRINTED_NOTHING`].
    pub(crate) const OUTER: &str = "/w/debug/build/atomos-ci/01/out/run-0123456789abcdef";

    /// [`PRINTED_NOTHING`], its test `outer::fails` printing `before` before
    /// its panic, as libtest captures what a test printed, and `after` in
    /// its panic's message after its first line.
    pub(crate) fn printing(before: &str, after: &str) -> String {
        const PANIC: &str = "thread 'outer::fails' (11) panicked at";
        const MESSAGE: &str = "the log holds the judging's line\n";
        PRINTED_NOTHING
            .replacen(PANIC, &format!("{before}{PANIC}"), 1)
            .replacen(MESSAGE, &format!("{MESSAGE}{after}"), 1)
    }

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
                },
                Ran {
                    program: 0,
                    name: "one::ignored".to_owned(),
                    came: Came::Ignored,
                    libtest: true,
                },
                Ran {
                    program: 0,
                    name: "one::passes".to_owned(),
                    came: Came::Passed,
                    libtest: true,
                },
                Ran {
                    program: 1,
                    name: "opens".to_owned(),
                    came: Came::Passed,
                    libtest: true,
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

    /// Verifies: REQ-CI-602. Technique: equivalence partitioning of a line
    /// framed as atomos-test-harness frames a failure's message, `---- <x>
    /// ----`, by where it stands: among a program's results, before its
    /// failures. Oracle: the harness's report (atomos-test-harness
    /// src/report.rs), which writes the frame after `failures:` alone --
    /// elsewhere it is a program's own output, and names no test.
    #[test]
    fn a_harness_s_frame_among_results_is_a_program_s_own_output() {
        let read = read(
            "     Running /w/deps/window-01\n\
             test a ... ok\n\
             ---- the window's state ----\n\
             test b ... ok\n",
        );
        assert_eq!(came(&read), [("a", Came::Passed), ("b", Came::Passed)]);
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
        assert!(!read.tests[0].libtest);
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

    /// Each test `read` names, by its name, with how it came out.
    fn came(read: &super::Read) -> Vec<(&str, Came)> {
        let mut came: Vec<(&str, Came)> = read
            .tests
            .iter()
            .map(|test| (test.name.as_str(), test.came.clone()))
            .collect();
        came.sort_by(|a, b| a.0.cmp(b.0));
        came
    }

    /// Verifies: REQ-CI-602. Technique: equivalence partitioning of what a
    /// failed test prints -- nothing, and a whole log of cargo's tests with
    /// every line the reader reads -- in libtest's captured output and in
    /// atomos-test-harness's, read alone and against the run's programs.
    /// Oracle: libtest's frame -- a failed test's output runs from its
    /// heading to the next failed test's heading or to the list of failures
    /// that names it, and is its message alone: the log is read as it is
    /// without it, the test's own panic its cause.
    #[test]
    fn a_test_s_captured_output_is_its_message_alone() {
        let plain = read(PRINTED_NOTHING);
        assert_eq!(read(PRINTED_A_LOG), plain);
        assert_eq!(
            came(&plain),
            [
                (
                    "outer::fails",
                    Came::Failed {
                        site: Some("crates/atomos-ci/tests/run.rs:665:5".to_owned()),
                        message: Some("the log holds the judging's line".to_owned()),
                    }
                ),
                ("passes", Came::Passed),
                (
                    "second",
                    Came::Failed {
                        site: Some("crates/atomos-ci/tests/run.rs:700:5".to_owned()),
                        message: Some("two".to_owned()),
                    }
                ),
            ]
        );
        assert_eq!(
            (
                plain.programs.clone(),
                plain.failed.clone(),
                plain.findings.clone(),
                plain.counted,
                plain.cut_short,
                plain.refused.clone()
            ),
            (
                vec![Program {
                    path: OUTER.to_owned()
                }],
                vec![(0, "ended with status 101".to_owned())],
                vec![true],
                Some(1),
                false,
                Vec::new()
            )
        );
        assert!(plain.tests.iter().all(|test| test.libtest));
        // atomos-test-harness's frame, `---- <name> ----` among its
        // failures: its message alike.
        let harness = |log: &str| log.replace(" stdout ----", " ----");
        let framed = read(&harness(PRINTED_NOTHING));
        assert_eq!(read(&harness(PRINTED_A_LOG)), framed);
        assert_eq!(
            came(&framed)
                .iter()
                .map(|(name, _)| *name)
                .collect::<Vec<_>>(),
            ["outer::fails", "passes", "second"]
        );
        // Read against the run's programs, the same.
        let started = BTreeSet::from([OUTER.to_owned()]);
        assert_eq!(
            read_started(PRINTED_A_LOG, &started),
            read_started(PRINTED_NOTHING, &started)
        );
    }

    /// Verifies: REQ-CI-602, REQ-CI-603. Technique: equivalence
    /// partitioning of a failed test's heading whose program lists no
    /// failure naming it -- a heading before any result, a program that
    /// passed after it, one killed while it printed its failures -- read
    /// with no record of the run's programs. Oracle: libtest's frame, whose
    /// list of failures is the one end of a test's captured output known to
    /// be its: without it the heading stands alone, and what follows is
    /// read -- the next program's failure, the stage's finding and count.
    #[test]
    fn a_heading_its_program_lists_no_failure_for_stands_alone() {
        let read = read(
            "     Running /w/deps/a-01\n\
             ---- note stdout ----\n\
             test a1 ... ok\n\
             test result: ok. 1 passed; 0 failed\n\
             \x20    Running /w/deps/b-02\n\
             test b1 ... FAILED\n\
             \n\
             failures:\n\
             \n\
             ---- b1 stdout ----\n\
             thread 'b1' (2) panicked at src/b.rs:1:2:\n\
             cut\n\
             \x20    Running /w/deps/c-03\n\
             test c1 ... FAILED\n\
             error: test failed: /w/deps/c-03 of atomos-c ended with status 101\n\
             \x20 FAIL  c failed\n\
             \x20 1 finding(s) in stage affected\n",
        );
        assert_eq!(
            read.failed,
            [(2, "ended with status 101".to_owned())],
            "{:?}",
            read.programs
        );
        assert_eq!((read.findings, read.counted), (vec![true], Some(1)));
        let mut tests: Vec<(&str, usize, bool)> = read
            .tests
            .iter()
            .map(|test| {
                (
                    test.name.as_str(),
                    test.program,
                    matches!(test.came, Came::Failed { .. }),
                )
            })
            .collect();
        tests.sort_unstable();
        assert_eq!(
            tests,
            [
                ("a1", 0, false),
                ("b1", 1, true),
                ("c1", 2, true),
                ("note", 0, true)
            ]
        );
    }

    /// Verifies: REQ-CI-602. Technique: equivalence partitioning of a
    /// program by the run's record of what it started -- started, not
    /// started (its heading, its failure said twice) -- and of where a
    /// failed test's program ends among programs started, before a list of
    /// failures naming it: another's heading, another's failure. Oracle:
    /// the test programs' runner's record -- a program is the run's only
    /// where the run started it; what another says is the output of the
    /// program running, its failure refused once; and a list past its
    /// program's end is another program's, so the heading stands alone.
    #[test]
    fn a_program_the_run_did_not_start_is_no_program_of_the_log() {
        let started = BTreeSet::from(["/w/deps/a-01".to_owned(), "/w/deps/b-02".to_owned()]);
        let read = read_started(
            "     Running /w/deps/a-01\n\
             test one ... ok\n\
             \x20    Running /tmp/.tmp01/window-01\n\
             test closes ... FAILED\n\
             error: test failed: /tmp/.tmp01/window-01 of atomos-files ended with status 101\n\
             error: test failed: /tmp/.tmp01/window-01 of atomos-files ended with status 101\n\
             test two ... ok\n\
             \x20    Running /w/deps/b-02\n\
             ---- three stdout ----\n\
             thread 'three' (2) panicked at src/b.rs:1:2:\n\
             said\n\
             \x20    Running /w/deps/a-01\n\
             ---- four stdout ----\n\
             thread 'four' (3) panicked at src/c.rs:3:4:\n\
             also\n\
             failures:\n\
             \x20   three\n\
             error: test failed: /w/deps/b-02 of atomos-b ended with status 101\n\
             failures:\n\
             \x20   four\n",
            &started,
        );
        assert_eq!(
            read.programs,
            [
                Program {
                    path: "/w/deps/a-01".to_owned()
                },
                Program {
                    path: "/w/deps/b-02".to_owned()
                }
            ]
        );
        assert_eq!(
            read.refused,
            ["error: test failed: /tmp/.tmp01/window-01 of atomos-files ended with status 101"]
        );
        assert_eq!(read.failed, [(1, "ended with status 101".to_owned())]);
        let mut tests: Vec<(&str, usize, Came)> = read
            .tests
            .iter()
            .map(|test| (test.name.as_str(), test.program, test.came.clone()))
            .collect();
        tests.sort_by(|a, b| a.0.cmp(b.0));
        let failed = |site: &str, message: &str| Came::Failed {
            site: Some(site.to_owned()),
            message: Some(message.to_owned()),
        };
        assert_eq!(
            tests,
            [
                (
                    "closes",
                    0,
                    Came::Failed {
                        site: None,
                        message: None
                    }
                ),
                ("four", 0, failed("src/c.rs:3:4", "also")),
                ("one", 0, Came::Passed),
                ("three", 1, failed("src/b.rs:1:2", "said")),
                ("two", 0, Came::Passed),
            ]
        );
    }

    /// Verifies: REQ-CI-602, REQ-CI-603. Technique: scenario -- the gap
    /// roadmap M0.600 leaves until the test record replaces this reader: a
    /// coverage stage's log cut to its failures' lines, a test of the run
    /// whose captured output printed a failure of a program the run did not
    /// start. Oracle: the cut holds no list naming the test, so its heading
    /// goes with the refused line, and its program is one that failed
    /// naming no test -- failed, never a test quarantine could hold.
    #[test]
    fn a_test_whose_cut_output_printed_a_refused_failure_goes_with_it() {
        let started = BTreeSet::from(["/w/files-01".to_owned()]);
        let read = read_started(
            "---- closes stdout ----\n\
             error: test failed: /tmp/.tmp01/window-01 of atomos-files ended with status 101\n\
             error: test failed: /w/files-01 of atomos-files ended with status 101\n",
            &started,
        );
        assert!(read.tests.is_empty(), "{:?}", read.tests);
        assert_eq!(
            read.refused,
            ["error: test failed: /tmp/.tmp01/window-01 of atomos-files ended with status 101"]
        );
        assert_eq!(read.unnamed().len(), 1);
        assert_eq!(read.programs[read.unnamed()[0].0].path, "/w/files-01");
    }

    /// Verifies: REQ-CI-602. Technique: scenario -- the coverage stage's
    /// log and run its gate kept (tests/fixtures/verdict), whose verdict
    /// named ten failed tests `closes` of programs under a temporary
    /// directory, what atomos-ci's tests/run.rs printed of its fixture.
    /// Oracle: the runner's record of what that run started
    /// (coverage-started.tsv) -- every program read is one it started, each
    /// failure of another is refused once, and the one program that failed
    /// is atomos-files' window, as its own failure and its tests' list say.
    #[test]
    fn the_kept_coverage_log_names_no_program_the_run_did_not_start() {
        let started = kept_started();
        let read = read_started(KEPT_WHOLE, &started);
        assert_eq!(read.programs.len(), started.len());
        assert!(
            read.programs
                .iter()
                .all(|program| started.contains(&program.path)),
            "{:?}",
            read.programs
        );
        assert_eq!(read.refused.len(), 10, "{:?}", read.refused);
        assert!(
            read.refused.iter().all(|refused| {
                refused.starts_with("error: test failed: /tmp/.tmp")
                    && refused.ends_with("/window-01 of atomos-files ended with status 101")
            }),
            "{:?}",
            read.refused
        );
        let window = read
            .programs
            .iter()
            .position(|program| program.path.ends_with("/out/window-107e4e2f01c87154"))
            .expect("atomos-files' window");
        assert_eq!(read.failed, [(window, "ended with status 101".to_owned())]);
        assert_eq!(read.unnamed(), []);
        let windows: Vec<&str> = read
            .tests
            .iter()
            .filter(|test| test.program == window && matches!(test.came, Came::Failed { .. }))
            .map(|test| test.name.as_str())
            .collect();
        assert_eq!(
            windows,
            ["earlier_versions_are_listed_by_day_restored_beside_the_file_and_put_in_its_place"]
        );
        // The stage's own log, the failures' lines alone: the same ten
        // refused, the headings said before each with it, and its one
        // finding one of failed tests, the window's.
        let stage = read_started(KEPT_STAGE, &started);
        assert_eq!(stage.refused, read.refused);
        assert_eq!(
            stage
                .tests
                .iter()
                .map(|test| (test.name.as_str(), test.program))
                .collect::<Vec<_>>(),
            [(windows[0], 0)]
        );
        assert_eq!(stage.programs[0].path, read.programs[window].path);
        assert_eq!((stage.findings, stage.counted), (vec![true], Some(1)));
    }

    /// The lines a failed test may print, as the property draws them:
    /// every line the reader reads -- of programs, tests and names of no
    /// failed test of [`printing`]'s -- and any text.
    fn printed_line() -> impl Strategy<Value = String> {
        let names = prop::sample::select(vec!["closes", "opens", "a::b", "outer"]);
        let programs = prop::sample::select(vec!["/tmp/.tmp01/window-01", "/w/deps/other-02", "-"]);
        prop_oneof![
            "[^\n]{0,40}",
            programs
                .clone()
                .prop_map(|program| format!("     Running {program}")),
            programs.prop_map(|program| format!(
                "error: test failed: {program} of atomos-x ended with status 101"
            )),
            names
                .clone()
                .prop_map(|name| format!("test {name} ... FAILED")),
            names.clone().prop_map(|name| format!("test {name} ... ok")),
            names.clone().prop_map(|name| format!("test {name} ... ")),
            names
                .clone()
                .prop_map(|name| format!("---- {name} stdout ----")),
            names.clone().prop_map(|name| format!("---- {name} ----")),
            names.clone().prop_map(|name| format!("    {name}")),
            names.prop_map(|name| format!("thread '{name}' (1) panicked at src/x.rs:1:2:")),
            prop::sample::select(vec![
                "failures:",
                "ok",
                "FAILED",
                "ignored",
                "running 2 tests",
                "test result: FAILED. 1 passed; 1 failed",
                "FAILED: a check",
                "DEADLINE: x ran past its deadline of 2 s",
                "(not started: the run was ended first)",
                "  FAIL  affected failed",
                "  3 finding(s) in stage affected",
                "minimal failing input: x = 0",
                "",
            ])
            .prop_map(str::to_owned),
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-602. Technique: metamorphic -- any lines a
        /// failed test prints before its panic and in its panic's message,
        /// of every kind the reader reads, change nothing read of the log,
        /// read alone or against the run's programs; but for the lines that
        /// end its output by libtest's frame, which a test's output cannot
        /// hold without ending there -- the list of failures naming it, the
        /// heading of the program's other failed test, its program's failure
        /// (and, read against the run's programs, another started program's
        /// heading or failure, none of which the lines name) -- and a panic
        /// of its own thread before its own. Oracle: the log read with the
        /// test printing nothing.
        #[test]
        fn what_a_failed_test_prints_changes_nothing_read(
            before in prop::collection::vec(printed_line(), 0..20),
            after in prop::collection::vec(printed_line(), 0..40)
        ) {
            let ends = |line: &str| {
                matches!(line.trim(), "outer::fails" | "second")
                    || line.starts_with("---- second ")
                    || line.starts_with("thread 'outer::fails'")
                    || line.contains(&format!("test failed: {OUTER} "))
            };
            let printed = |lines: &[String]| -> String {
                lines
                    .iter()
                    .filter(|line| !ends(line))
                    .flat_map(|line| [line.as_str(), "\n"])
                    .collect()
            };
            let log = printing(&printed(&before), &printed(&after));
            prop_assert_eq!(read(&log), read(PRINTED_NOTHING));
            let started = BTreeSet::from([OUTER.to_owned()]);
            prop_assert_eq!(
                read_started(&log, &started),
                read_started(PRINTED_NOTHING, &started)
            );
        }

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
