// SPDX-License-Identifier: Apache-2.0

//! The timelines of what the effect stage's tests ran, summed by phase once
//! the stage ends (archreview-r44 R44-6, B-4): every `atomos` a test starts
//! -- an image built, a machine tested -- writes its timeline (`ATOMOS_TIMINGS`,
//! roadmap M15.49, docs/cli.md "Its timeline") into a file of its own in the
//! directory the driver names in [`VARIABLE`] (`atomos_testkit::timelines`),
//! and so does each project the recipes job builds ([`crate::recipes`]). The
//! directory is the run's, `target/ci/<run>/<job>.timelines/`, kept with the
//! run's events and logs; the job's log ends with the phases of them all and
//! of each test, and `phases.tsv` beside the timelines holds a row for each
//! test and phase. Said, never judged, as the bench says its phases: a
//! build that found its steps kept and one that ran them take two times by
//! construction.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::bench::timeline::{self, Timed};

/// What names the directory a job's programs write their timelines to:
/// the same word the acceptance tests read (`atomos_testkit::timelines::VARIABLE`).
pub const VARIABLE: &str = "ATOMOS_CI_TIMELINES";

/// The file beside the timelines that holds each test's phases.
pub const PHASES: &str = "phases.tsv";

/// The directory of the timelines of the job whose log is `log`: its name,
/// `.timelines` for `.log`, from the root of the file system -- the tests it
/// is handed to run in their package's directory, and each `atomos` in the
/// directory its test chose, where a relative path names another place or
/// none (a relative `CARGO_TARGET_DIR`). As given where the driver's own
/// directory cannot be read, which nothing then started from it finds.
#[must_use]
pub fn directory(log: &Path) -> PathBuf {
    let named = log.with_extension("timelines");
    std::path::absolute(&named).unwrap_or(named)
}

/// The file the program that builds `name` writes its timeline to, where
/// the job it runs in was named a directory for them in [`VARIABLE`]: none
/// where it was not.
#[must_use]
pub fn file(name: &str) -> Option<PathBuf> {
    file_in(std::env::var_os(VARIABLE), name)
}

/// [`file()`] in the directory `named`, where it names one and is not empty.
fn file_in(named: Option<std::ffi::OsString>, name: &str) -> Option<PathBuf> {
    named
        .filter(|directory| !directory.is_empty())
        .map(|directory| Path::new(&directory).join(format!("{name}.json")))
}

/// The phases of the timelines of one test, or of one project the recipes
/// job built: every command it ran, summed.
#[derive(Debug, Clone, PartialEq)]
pub struct Summed {
    /// The test, as its timelines are named.
    pub test: String,
    /// How many of its commands timed something.
    pub commands: usize,
    /// How long its commands took, each whole.
    pub took: f64,
    /// Each phase's time, the longest first.
    pub phases: Vec<(String, f64)>,
}

/// What the timelines in a directory say.
#[derive(Debug, PartialEq, Default)]
pub struct Read {
    /// Each test that timed something, the longest first.
    pub tests: Vec<Summed>,
    /// The phases over every test, the longest first.
    pub phases: Vec<(String, f64)>,
    /// The timelines that could not be read, and why: a command stopped
    /// halfway through an event, a disk that filled.
    pub unread: Vec<(String, String)>,
}

/// The test a timeline's file is of: its name without `.json` and without
/// the process and the number of the command, `<process>-<number>`, where it
/// has them.
fn test_of(file: &str) -> &str {
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    let name = file.strip_suffix(".json").unwrap_or(file);
    match name.rsplit_once('.') {
        Some((test, numbered))
            if numbered
                .split_once('-')
                .is_some_and(|(process, number)| digits(process) && digits(number)) =>
        {
            test
        }
        _ => name,
    }
}

/// Each phase of `events` summed, the longest first.
fn longest_first(events: &[Timed]) -> Vec<(String, f64)> {
    let mut phases = timeline::by_phase(events);
    phases.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    phases
}

/// The timelines in `directory` read and summed by test and phase: one
/// that cannot be read named with why, one that timed nothing left out.
///
/// # Errors
///
/// The directory could not be read.
pub fn read(directory: &Path) -> Result<Read, std::io::Error> {
    let mut files: Vec<(String, PathBuf)> = std::fs::read_dir(directory)?
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let path = entry.path();
            path.extension()
                .is_some_and(|extension| extension == "json")
                .then_some((name, path))
        })
        .collect();
    files.sort();
    let mut read = Read::default();
    let mut by_test: Vec<(String, usize, Vec<Timed>)> = Vec::new();
    for (name, path) in files {
        let events = std::fs::read_to_string(&path)
            .map_err(|error| atomos_error::said(&error))
            .and_then(|text| timeline::read(&text).map_err(|error| atomos_error::said(&error)));
        let events = match events {
            Ok(events) if events.is_empty() => continue,
            Ok(events) => events,
            Err(why) => {
                read.unread.push((name, why));
                continue;
            }
        };
        let test = test_of(&name);
        match by_test.iter_mut().find(|(known, _, _)| known == test) {
            Some((_, commands, all)) => {
                *commands += 1;
                all.extend(events);
            }
            None => by_test.push((test.to_owned(), 1, events)),
        }
    }
    let every: Vec<Timed> = by_test
        .iter()
        .flat_map(|(_, _, events)| events.iter().cloned())
        .collect();
    read.phases = longest_first(&every);
    read.tests = by_test
        .into_iter()
        .map(|(test, commands, events)| Summed {
            took: events
                .iter()
                .filter(|event| event.phase == "route")
                .map(|event| event.took)
                .sum(),
            phases: longest_first(&events),
            test,
            commands,
        })
        .collect();
    read.tests
        .sort_by(|a, b| b.took.total_cmp(&a.took).then_with(|| a.test.cmp(&b.test)));
    Ok(read)
}

/// `phases`, as a line says them: each with its seconds.
fn listed(phases: &[(String, f64)]) -> String {
    phases
        .iter()
        .map(|(phase, seconds)| format!("{phase} {seconds:.1} s"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The lines the job's log ends with: how many commands of how many tests
/// timed something, where, their phases over them all, and each test's,
/// the longest first; each timeline that could not be read, with why.
#[must_use]
pub fn said(read: &Read, directory: &Path) -> Vec<String> {
    let commands: usize = read.tests.iter().map(|test| test.commands).sum();
    let mut lines = vec![format!(
        "timelines: {commands} commands of {} tests timed in {}, by phase -- said, never \
         judged: {}",
        read.tests.len(),
        directory.display(),
        if read.phases.is_empty() {
            "none".to_owned()
        } else {
            listed(&read.phases)
        }
    )];
    for test in &read.tests {
        lines.push(format!(
            "    {:9.1} s  {}: {}",
            test.took,
            test.test,
            listed(&test.phases)
        ));
    }
    for (file, why) in &read.unread {
        lines.push(format!("timelines: {file} could not be read: {why}"));
    }
    lines
}

/// `phases.tsv`: a header, then a row for each test and phase -- the test,
/// the phase, its seconds.
#[must_use]
pub fn tabled(read: &Read) -> String {
    let mut table = String::from("test\tphase\tseconds\n");
    for test in &read.tests {
        for (phase, seconds) in &test.phases {
            let _ = writeln!(table, "{}\t{phase}\t{seconds:.3}", test.test);
        }
    }
    table
}

/// The timelines in `directory` summed, [`PHASES`] written beside them and
/// the lines of [`said`] appended to `log`: what could not be done said in
/// the log in their place. Nothing where the job made no timeline.
pub fn summed_into(directory: &Path, log: &Path) {
    let lines = match read(directory) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
        Ok(read) => {
            let table = directory.join(PHASES);
            let mut lines = said(&read, directory);
            if let Err(error) = std::fs::write(&table, tabled(&read)) {
                lines.push(format!(
                    "timelines: {} could not be written: {}",
                    table.display(),
                    atomos_error::said(&error)
                ));
            }
            lines
        }
        Err(error) => vec![format!(
            "timelines: {} could not be read: {}",
            directory.display(),
            atomos_error::said(&error)
        )],
    };
    // A log that cannot be opened leaves the outcome to say what the job
    // found.
    let text = lines.iter().fold(String::new(), |mut text, line| {
        let _ = writeln!(text, "{line}");
        text
    });
    let _ = crate::continuous::appended(log, &text);
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::Path;

    use super::{
        PHASES, Read, Summed, VARIABLE, directory, file_in, read, said, summed_into, tabled,
        test_of,
    };

    /// A build's timeline as `atomos` writes one, not closed.
    const BUILD: &str = r#"[
{"args":{"outcome":"ran","route":"Build gw01"},"cat":"fetch","dur":2000000,"name":"Read package indexes","ph":"X","pid":7,"tid":1,"ts":0},
{"args":{"module":"zfs","outcome":"cached","route":"Build gw01"},"cat":"step","dur":1000000,"name":"Build OpenZFS","ph":"X","pid":7,"tid":1,"ts":2000000},
{"cat":"route","dur":3500000,"name":"Build gw01","ph":"X","pid":7,"tid":1,"ts":0}"#;

    /// A test's timeline: the machine started, asked and broken.
    const TESTED: &str = r#"[
{"args":{"outcome":"ran","route":"Test gw01"},"cat":"start","dur":5000000,"name":"Start gw01","ph":"X","pid":8,"tid":1,"ts":0},
{"args":{"outcome":"ran","route":"Break what gw01 claims"},"cat":"broken","dur":40000000,"name":"Break each claim","ph":"X","pid":8,"tid":2,"ts":5000000},
{"cat":"route","dur":45000000,"name":"Test gw01","ph":"X","pid":8,"tid":1,"ts":0}"#;

    /// The word the driver names the directory by is the word the tests
    /// read it by.
    #[test]
    fn the_driver_names_the_directory_by_the_word_the_tests_read() {
        // Technique: example. Oracle: atomos-testkit's own constant.
        assert_eq!(VARIABLE, atomos_testkit::timelines::VARIABLE);
    }

    #[test]
    fn a_job_s_timelines_lie_beside_its_log_and_a_build_names_its_file() {
        // Technique: equivalence partition of the variable -- unset,
        // empty, a directory. Oracle: the run's directory as docs/ci.md
        // lays it out.
        assert_eq!(
            directory(Path::new("/r/effect-legacy.log")),
            Path::new("/r/effect-legacy.timelines")
        );
        // A log named from the driver's directory: its timelines from the
        // root, wherever a test or an `atomos` runs.
        assert_eq!(
            directory(Path::new("target/ci/1/effect-legacy.log")),
            std::env::current_dir()
                .expect("the test's directory")
                .join("target/ci/1/effect-legacy.timelines")
        );
        assert_eq!(file_in(None, "recipes.office"), None);
        assert_eq!(file_in(Some(OsString::new()), "recipes.office"), None);
        assert_eq!(
            file_in(Some(OsString::from("/r/t")), "recipes.office"),
            Some(Path::new("/r/t/recipes.office.json").to_owned())
        );
    }

    #[test]
    fn a_timeline_s_test_is_its_name_before_its_number() {
        // Technique: equivalence partition -- numbered, a name with dots
        // and no number, a number alone, a number that is no number, either
        // half empty. Oracle: atomos_testkit::timelines'
        // `<test>.<process>-<number>.json`.
        assert_eq!(test_of("pools::a_pool.41-007.json"), "pools::a_pool");
        assert_eq!(test_of("recipes.office.json"), "recipes.office");
        assert_eq!(test_of("a.007.json"), "a.007");
        assert_eq!(test_of("a.41-7b.json"), "a.41-7b");
        assert_eq!(test_of("a.-007.json"), "a.-007");
        assert_eq!(test_of("a.41-.json"), "a.41-");
        assert_eq!(test_of("plain"), "plain");
        assert_eq!(test_of("trailing..json"), "trailing.");
    }

    #[test]
    fn each_test_s_commands_are_summed_by_phase_and_the_longest_said_first() {
        // Technique: example over a directory of a build and a test of one
        // test, another test's build, a timeline that timed nothing, one
        // that is no timeline and a file that is none. Oracle: the sums by
        // hand.
        let at = tempfile::tempdir().expect("a directory");
        std::fs::write(at.path().join("first.9-000.json"), BUILD).expect("written");
        std::fs::write(at.path().join("first.9-001.json"), TESTED).expect("written");
        std::fs::write(at.path().join("second.9-000.json"), BUILD).expect("written");
        std::fs::write(at.path().join("second.9-001.json"), "").expect("written");
        std::fs::write(at.path().join("third.9-000.json"), "[\n{\"ph\": 1}").expect("written");
        std::fs::write(at.path().join("notes.txt"), "not read").expect("written");
        let read = read(at.path()).expect("read");
        assert_eq!(
            read.tests,
            [
                Summed {
                    test: "first".to_owned(),
                    commands: 2,
                    took: 48.5,
                    phases: vec![
                        ("broken".to_owned(), 40.0),
                        ("start".to_owned(), 5.0),
                        ("fetch".to_owned(), 2.0),
                        ("step".to_owned(), 1.0),
                    ],
                },
                Summed {
                    test: "second".to_owned(),
                    commands: 1,
                    took: 3.5,
                    phases: vec![("fetch".to_owned(), 2.0), ("step".to_owned(), 1.0)],
                },
            ]
        );
        assert_eq!(
            read.phases,
            [
                ("broken".to_owned(), 40.0),
                ("start".to_owned(), 5.0),
                ("fetch".to_owned(), 4.0),
                ("step".to_owned(), 2.0),
            ]
        );
        assert_eq!(read.unread.len(), 1);
        assert_eq!(read.unread[0].0, "third.9-000.json");
        assert!(
            read.unread[0].1.contains("no array of trace events"),
            "{:?}",
            read.unread
        );
        let lines = said(&read, Path::new("/r/t"));
        assert_eq!(
            lines,
            [
                "timelines: 3 commands of 2 tests timed in /r/t, by phase -- said, never judged: \
                 broken 40.0 s, start 5.0 s, fetch 4.0 s, step 2.0 s",
                "         48.5 s  first: broken 40.0 s, start 5.0 s, fetch 2.0 s, step 1.0 s",
                "          3.5 s  second: fetch 2.0 s, step 1.0 s",
                &format!(
                    "timelines: third.9-000.json could not be read: {}",
                    read.unread[0].1
                ),
            ]
        );
        assert_eq!(
            tabled(&read),
            "test\tphase\tseconds\nfirst\tbroken\t40.000\nfirst\tstart\t5.000\nfirst\tfetch\t2.000\n\
             first\tstep\t1.000\nsecond\tfetch\t2.000\nsecond\tstep\t1.000\n"
        );
    }

    #[test]
    fn a_timeline_that_cannot_be_read_is_named_with_why() {
        // Technique: error guessing -- a directory where a timeline is
        // named. Oracle: the error the system gives for reading one.
        let at = tempfile::tempdir().expect("a directory");
        std::fs::create_dir(at.path().join("held.9-000.json")).expect("made");
        let read = read(at.path()).expect("read");
        assert_eq!(
            read,
            Read {
                unread: vec![(
                    "held.9-000.json".to_owned(),
                    "Is a directory (os error 21)".to_owned()
                )],
                ..Read::default()
            }
        );
    }

    #[test]
    fn a_directory_without_a_timeline_says_none() {
        // Technique: boundary -- nothing timed. Oracle: one line, no
        // phases.
        let at = tempfile::tempdir().expect("a directory");
        let read = read(at.path()).expect("read");
        assert_eq!(read, Read::default());
        assert_eq!(
            said(&read, Path::new("/r/t")),
            [
                "timelines: 0 commands of 0 tests timed in /r/t, by phase -- said, never judged: none"
            ]
        );
    }

    #[test]
    fn the_sums_end_the_job_s_log_and_their_table_lies_beside_the_timelines() {
        // Technique: equivalence partition -- a job with timelines, one
        // without, a directory that cannot be read, a table that cannot be
        // written. Oracle: the log and the table as `said` and `tabled`
        // make them.
        let at = tempfile::tempdir().expect("a directory");
        let log = at.path().join("effect-legacy.log");
        std::fs::write(&log, "the job's own line\n").expect("written");
        let timelines = directory(&log);
        summed_into(&timelines, &log);
        assert_eq!(
            std::fs::read_to_string(&log).expect("read"),
            "the job's own line\n",
            "no directory, nothing said"
        );
        std::fs::create_dir(&timelines).expect("made");
        std::fs::write(timelines.join("first.9-000.json"), BUILD).expect("written");
        summed_into(&timelines, &log);
        let logged = std::fs::read_to_string(&log).expect("read");
        assert!(
            logged.starts_with("the job's own line\ntimelines: 1 commands of 1 tests timed in ")
                && logged.ends_with("first: fetch 2.0 s, step 1.0 s\n"),
            "{logged}"
        );
        assert_eq!(
            std::fs::read_to_string(timelines.join(PHASES)).expect("read"),
            "test\tphase\tseconds\nfirst\tfetch\t2.000\nfirst\tstep\t1.000\n"
        );
        // A log that cannot be opened: the table written all the same.
        std::fs::remove_file(timelines.join(PHASES)).expect("removed");
        summed_into(&timelines, at.path());
        assert_eq!(
            std::fs::read_to_string(timelines.join(PHASES)).expect("read"),
            "test\tphase\tseconds\nfirst\tfetch\t2.000\nfirst\tstep\t1.000\n"
        );
        // The table's place taken by a directory: said in the log.
        std::fs::remove_file(timelines.join(PHASES)).expect("removed");
        std::fs::create_dir(timelines.join(PHASES)).expect("made");
        summed_into(&timelines, &log);
        let logged = std::fs::read_to_string(&log).expect("read");
        assert!(
            logged.trim_end().ends_with(&format!(
                "{} could not be written: Is a directory (os error 21)",
                timelines.join(PHASES).display()
            )),
            "{logged}"
        );
        // A directory that cannot be read: said in its place.
        let file = at.path().join("a-file.timelines");
        std::fs::write(&file, "").expect("written");
        let other = at.path().join("other.log");
        summed_into(&file, &other);
        assert_eq!(
            std::fs::read_to_string(&other).expect("read"),
            format!(
                "timelines: {} could not be read: Not a directory (os error 20)\n",
                file.display()
            )
        );
    }
}
