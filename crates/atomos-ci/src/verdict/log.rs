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
            reading.ran(&name, came, true);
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
            // heading; the same words further on are a test's output.
            if let Some(at) = reading.current
                && index > 0
                && heading(lines[index - 1]).is_some()
                && !reading.read.not_started.contains(&at)
            {
                reading.read.not_started.push(at);
            }
        } else if line.trim_start().starts_with("Running ") {
            if let Some(program) = heading(line) {
                // What the program before said of its tests is all it said.
                reading.flush();
                reading.current = Some(reading.program(program));
            }
        } else if let Some((program, how)) = failure_line(line) {
            let at = reading.program(program);
            // What failed since the program's heading was its.
            reading.claim(at);
            reading.read.failed.push((at, how.to_owned()));
            reading.current = None;
            failed_since = true;
        } else if let Some((name, came)) = result_line(line) {
            reading.ran(name, came, true);
        } else if let Some(name) = line
            .strip_prefix("---- ")
            .and_then(|rest| rest.strip_suffix(" stdout ----"))
        {
            let (site, message, property) = panic_after(&lines[index + 1..]);
            // A property's failure is its input's, which a run by its name
            // draws anew: it is not run again.
            reading.ran(name, Came::Failed { site, message }, !property);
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

/// The first panic in `after`, the lines after a failed test's heading,
/// before the next heading: its site and its message's first line.
fn panic_after(after: &[&str]) -> (Option<String>, Option<String>, bool) {
    let section: Vec<&str> = after
        .iter()
        .take(PANIC_WITHIN)
        .take_while(|line| !line.starts_with("---- ") && **line != "failures:")
        .copied()
        .collect();
    // proptest says the input it shrank a failure to.
    let property = section
        .iter()
        .any(|line| line.contains("minimal failing input"));
    for (offset, line) in section.iter().enumerate() {
        if let Some(site) = panic_site(line) {
            return (
                Some(site.to_owned()),
                message_after(&section[offset + 1..]),
                property,
            );
        }
    }
    (None, None, property)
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
    /// The tests said since the last program ended, by name: each with
    /// the program it ran in, where one was running.
    pending: BTreeMap<String, (Option<usize>, Came, bool)>,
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
mod tests {
    use proptest::prelude::*;

    use super::{Came, Program, Ran, read};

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
