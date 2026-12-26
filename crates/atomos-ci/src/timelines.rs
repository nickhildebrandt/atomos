// SPDX-License-Identifier: Apache-2.0

//! The timelines of what the effect stage's tests ran, summed by phase once
//! the stage ends (archreview-r44 R44-6, B-4), read from the one place they
//! are kept: the run's records of its QEMU tests ([`crate::run::RECORDS`],
//! atomos-testkit's evidence), where every program a test runs to its end
//! writes its timeline (`ATOMOS_TIMINGS`, roadmap M15.49, docs/cli.md "Its
//! timeline") as `<program>/<test>/programs/<n>.json` -- every `atomos` a
//! test starts, each image built and each machine tested, step by step. The
//! job's log ends with the phases of them all and of each test, and
//! `<job>.phases.tsv` beside it holds a row for each test and phase. Said,
//! never judged, as the bench says its phases: a build that found its steps
//! kept and one that ran them take two times by construction.
//!
//! What runs in no QEMU test keeps no record, and is in no sum: the recipes
//! job's builds of the projects (`crate::recipes`), and the engine's tests
//! that build an image in-process, which start no program. Nor is a program
//! a test starts on a thread other than its own, which its record does not
//! follow: the prober's and the router's builds beside the client's in
//! atomos-cli's `routed` test, and the variants the release tier boots at
//! once.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::bench::timeline::{self, Timed};

/// What a record keeps its programs' timelines in, a file each:
/// atomos-testkit's evidence, `programs/<n>.json`.
pub const PROGRAMS: &str = "programs";

/// The extension of the file beside a job's log that holds each test's
/// phases: `<job>.phases.tsv`.
pub const PHASES: &str = "phases.tsv";

/// The phases of the programs one test ran: every one of them, summed.
#[derive(Debug, Clone, PartialEq)]
pub struct Summed {
    /// The test, as its record is named.
    pub test: String,
    /// How many of its programs timed something.
    pub commands: usize,
    /// How long its programs took, each whole.
    pub took: f64,
    /// Each phase's time, the longest first.
    pub phases: Vec<(String, f64)>,
}

/// What the programs' timelines in a run's records say.
#[derive(Debug, PartialEq, Default)]
pub struct Read {
    /// Each test that timed something, the longest first.
    pub tests: Vec<Summed>,
    /// The phases over every test, the longest first.
    pub phases: Vec<(String, f64)>,
    /// The timelines that could not be read, by their path in the records,
    /// and why: a program stopped halfway through an event, a disk that
    /// filled.
    pub unread: Vec<(String, String)>,
}

/// Each phase of `events` summed, the longest first.
fn longest_first(events: &[Timed]) -> Vec<(String, f64)> {
    let mut phases = timeline::by_phase(events);
    phases.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    phases
}

/// The directories in `directory`, by name, in order: none where it holds
/// none, or cannot be read.
fn directories(directory: &Path) -> Vec<(String, PathBuf)> {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return Vec::new();
    };
    let mut found: Vec<(String, PathBuf)> = entries
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .filter_map(|entry| Some((entry.file_name().into_string().ok()?, entry.path())))
        .collect();
    found.sort();
    found
}

/// The programs' timelines of the record `record`, in the order they ran:
/// `programs/<n>.json` by `n`.
fn programs_of(record: &Path) -> Vec<(usize, PathBuf)> {
    let Ok(entries) = std::fs::read_dir(record.join(PROGRAMS)) else {
        return Vec::new();
    };
    let mut found: Vec<(usize, PathBuf)> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let number = name.strip_suffix(".json")?.parse().ok()?;
            Some((number, entry.path()))
        })
        .collect();
    found.sort();
    found
}

/// The records in `records` -- `<program>/<test>/` -- read, and their
/// programs' timelines summed by test and phase: one that cannot be read
/// named with why, one that timed nothing left out, a test whose programs
/// timed nothing in none.
///
/// # Errors
///
/// The directory could not be read.
pub fn read(records: &Path) -> Result<Read, std::io::Error> {
    std::fs::read_dir(records)?;
    let mut read = Read::default();
    let mut by_test: Vec<(String, usize, Vec<Timed>)> = Vec::new();
    for (program, programs) in directories(records) {
        for (test, record) in directories(&programs) {
            let mut commands = 0;
            let mut all = Vec::new();
            for (number, path) in programs_of(&record) {
                let events = std::fs::read_to_string(&path)
                    .map_err(|error| atomos_error::said(&error))
                    .and_then(|text| {
                        timeline::read(&text).map_err(|error| atomos_error::said(&error))
                    });
                match events {
                    Ok(events) if events.is_empty() => {}
                    Ok(events) => {
                        commands += 1;
                        all.extend(events);
                    }
                    Err(why) => read
                        .unread
                        .push((format!("{program}/{test}/{PROGRAMS}/{number}.json"), why)),
                }
            }
            if commands > 0 {
                by_test.push((test, commands, all));
            }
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

/// The lines the job's log ends with: how many programs of how many tests
/// timed something, in which records, their phases over them all, and each
/// test's, the longest first; each timeline that could not be read, with
/// why.
#[must_use]
pub fn said(read: &Read, records: &Path) -> Vec<String> {
    let commands: usize = read.tests.iter().map(|test| test.commands).sum();
    let mut lines = vec![format!(
        "timelines: {commands} commands of {} tests timed in {}, by phase -- said, never \
         judged: {}",
        read.tests.len(),
        records.display(),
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

/// [`PHASES`]: a header, then a row for each test and phase -- the test,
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

/// The run's `records` read and summed, [`PHASES`] written beside the
/// job's `log` and the lines of [`said`] appended to it: what could not be
/// done said in the log in their place. Nothing where the run kept no
/// record.
pub fn summed_into(records: &Path, log: &Path) {
    let lines = match read(records) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
        Ok(read) => {
            let table = log.with_extension(PHASES);
            let mut lines = said(&read, records);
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
            records.display(),
            atomos_error::said(&error)
        )],
    };
    let appended = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(log);
    if let Ok(log) = appended {
        crate::run::written(log, &lines);
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{PHASES, PROGRAMS, Read, Summed, directories, read, said, summed_into, tabled};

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

    /// `timeline` written as the `number`th program's of `test`'s record,
    /// of the test program `program`, in `records`.
    fn written(records: &Path, (program, test): (&str, &str), number: usize, timeline: &str) {
        let programs = records.join(program).join(test).join(PROGRAMS);
        std::fs::create_dir_all(&programs).expect("made");
        std::fs::write(programs.join(format!("{number}.json")), timeline).expect("written");
    }

    #[test]
    fn the_records_are_read_where_the_harness_keeps_a_program_s_timeline() {
        // Technique: consistency check of the declarations. Oracle:
        // atomos-testkit's evidence, which writes `programs/<n>.json` in a
        // test's record.
        assert_eq!(PROGRAMS, atomos_testkit::evidence::PROGRAMS);
    }

    #[test]
    fn each_test_s_programs_are_summed_by_phase_and_the_longest_said_first() {
        // Technique: example over records of a build and a test of one
        // test, another test's build, a timeline that timed nothing, one
        // that is no timeline, a record with no programs and a file that is
        // none. Oracle: the sums by hand.
        let at = tempfile::tempdir().expect("a directory");
        let records = at.path();
        written(records, ("qemu-1", "first"), 1, BUILD);
        written(records, ("qemu-1", "first"), 2, TESTED);
        written(records, ("qemu-1", "second"), 1, BUILD);
        written(records, ("qemu-1", "second"), 2, "");
        written(records, ("qemu-2", "third"), 1, "[\n{\"ph\": 1}");
        std::fs::create_dir_all(records.join("qemu-2/fourth")).expect("made");
        std::fs::write(records.join("qemu-2/fourth/timeline.json"), TESTED).expect("written");
        std::fs::write(records.join("qemu-1/first/programs/notes.txt"), "x").expect("written");
        let read = read(records).expect("read");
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
        assert_eq!(read.unread[0].0, "qemu-2/third/programs/1.json");
        assert!(
            read.unread[0].1.contains("no array of trace events"),
            "{:?}",
            read.unread
        );
        let lines = said(&read, Path::new("/r/qemu"));
        assert_eq!(
            lines,
            [
                "timelines: 3 commands of 2 tests timed in /r/qemu, by phase -- said, never \
                 judged: broken 40.0 s, start 5.0 s, fetch 4.0 s, step 2.0 s",
                "         48.5 s  first: broken 40.0 s, start 5.0 s, fetch 2.0 s, step 1.0 s",
                "          3.5 s  second: fetch 2.0 s, step 1.0 s",
                &format!(
                    "timelines: qemu-2/third/programs/1.json could not be read: {}",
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
        std::fs::create_dir_all(at.path().join("qemu-1/held/programs/1.json")).expect("made");
        let read = read(at.path()).expect("read");
        assert_eq!(
            read,
            Read {
                unread: vec![(
                    "qemu-1/held/programs/1.json".to_owned(),
                    "Is a directory (os error 21)".to_owned()
                )],
                ..Read::default()
            }
        );
    }

    #[test]
    fn a_directory_that_cannot_be_read_holds_no_record() {
        // Technique: error guessing -- a test's directory gone between the
        // listing of its program's and its own read. Oracle: none of it
        // read, and no failure.
        assert_eq!(directories(Path::new("/nonexistent/records")), Vec::new());
    }

    #[test]
    fn records_without_a_timeline_say_none() {
        // Technique: boundary -- nothing timed. Oracle: one line, no
        // phases.
        let at = tempfile::tempdir().expect("a directory");
        let read = read(at.path()).expect("read");
        assert_eq!(read, Read::default());
        assert_eq!(
            said(&read, Path::new("/r/qemu")),
            [
                "timelines: 0 commands of 0 tests timed in /r/qemu, by phase -- said, never \
                 judged: none"
            ]
        );
    }

    #[test]
    fn the_sums_end_the_job_s_log_and_their_table_lies_beside_it() {
        // Technique: equivalence partition -- a run with records, one
        // without, records that cannot be read, a table that cannot be
        // written. Oracle: the log and the table as `said` and `tabled`
        // make them.
        let at = tempfile::tempdir().expect("a directory");
        let log = at.path().join("effect-legacy.log");
        let table = at.path().join("effect-legacy.phases.tsv");
        std::fs::write(&log, "the job's own line\n").expect("written");
        let records = at.path().join("qemu");
        summed_into(&records, &log);
        assert_eq!(
            std::fs::read_to_string(&log).expect("read"),
            "the job's own line\n",
            "no records, nothing said"
        );
        written(&records, ("qemu-1", "first"), 1, BUILD);
        summed_into(&records, &log);
        let logged = std::fs::read_to_string(&log).expect("read");
        assert!(
            logged.starts_with("the job's own line\ntimelines: 1 commands of 1 tests timed in ")
                && logged.ends_with("first: fetch 2.0 s, step 1.0 s\n"),
            "{logged}"
        );
        assert_eq!(log.with_extension(PHASES), table);
        assert_eq!(
            std::fs::read_to_string(&table).expect("read"),
            "test\tphase\tseconds\nfirst\tfetch\t2.000\nfirst\tstep\t1.000\n"
        );
        // A log that cannot be opened: the table written all the same.
        std::fs::remove_file(&table).expect("removed");
        let held = at.path().join("held.log");
        std::fs::create_dir(&held).expect("made");
        summed_into(&records, &held);
        assert_eq!(
            std::fs::read_to_string(held.with_extension(PHASES)).expect("read"),
            "test\tphase\tseconds\nfirst\tfetch\t2.000\nfirst\tstep\t1.000\n"
        );
        // The table's place taken by a directory: said in the log.
        std::fs::create_dir(&table).expect("made");
        summed_into(&records, &log);
        let logged = std::fs::read_to_string(&log).expect("read");
        assert!(
            logged.trim_end().ends_with(&format!(
                "{} could not be written: Is a directory (os error 21)",
                table.display()
            )),
            "{logged}"
        );
        // Records that cannot be read: said in their place.
        let file = at.path().join("a-file");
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
