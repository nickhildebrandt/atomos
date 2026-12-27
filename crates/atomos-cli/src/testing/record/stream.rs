// SPDX-License-Identifier: Apache-2.0

//! The event stream a run writes as it happens, to the file
//! `--report events=<file>` names: CTRF Stream 0.4.0, each event as
//! `atomos_test_record::stream` writes it, written and flushed to the file
//! at once, so that a run stopped midway leaves every claim it answered and
//! no closing record. What cannot be written is said with the file's name.

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::{Context as _, Error};
use atomos_test_record::stream::Stream;
use atomos_test_record::{Entry, Fault, Record};

/// An event stream being written to its file.
pub(super) struct Events {
    /// The stream, over its file -- or, in a test, over a writer that
    /// stands in for a file that fills.
    stream: Stream<Box<dyn Write + Send>>,
    /// Where it is, for what is said when it cannot be written.
    path: PathBuf,
}

impl Events {
    /// The stream at `path` of the run `run`, begun `now`: the file made
    /// anew and its opening record written.
    pub(super) fn begun(path: &Path, run: &str, now: SystemTime) -> Result<Self, Error> {
        let file = File::create(path)
            .with_context(|| format!("making the event stream {}", path.display()))?;
        let file: Box<dyn Write + Send> = Box::new(file);
        let stream = Stream::begun(file, run, &super::tool(), now)
            .with_context(|| format!("writing the event stream {}", path.display()))?;
        Ok(Self {
            stream,
            path: path.to_path_buf(),
        })
    }

    /// What was to be said, said -- or why not, with the file's name.
    fn said(&self, said: Result<(), std::io::Error>) -> Result<(), Error> {
        said.with_context(|| format!("writing the event stream {}", self.path.display()))
    }

    /// An answer of `entry`'s claim, its attempt numbered `attempt`.
    pub(super) fn attempt(
        &mut self,
        entry: &Entry,
        attempt: u32,
        now: SystemTime,
    ) -> Result<(), Error> {
        let said = self.stream.attempt(entry, attempt, now);
        self.said(said)
    }

    /// `entry`'s execution ended, its last attempt `attempt`'s.
    pub(super) fn ended(
        &mut self,
        entry: &Entry,
        attempt: u32,
        now: SystemTime,
    ) -> Result<(), Error> {
        let said = self.stream.ended(entry, attempt, now);
        self.said(said)
    }

    /// What stopped a machine's test, as an error of the run's.
    pub(super) fn fault(&mut self, fault: &Fault, now: SystemTime) -> Result<(), Error> {
        let said = self.stream.fault(fault, now);
        self.said(said)
    }

    /// The run ended: the closing record, the last.
    pub(super) fn closed(&mut self, record: &Record, now: SystemTime) -> Result<(), Error> {
        let said = self.stream.closed(record, now);
        self.said(said)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::time::SystemTime;

    use atomos_json::Value;
    use atomos_json::Value;
    use atomos_report_oracles::stream::{Ended, read};
    use atomos_test_record::{Entry, Verdict};
    use atomos_testkit::timeout::Timeout;

    use super::Events;
    use crate::command_line::arguments::{Report, ReportFormat};
    use crate::testing::record::Recording;
    use crate::testing::record::tests::{answered, kept_run, subject};

    /// The variable that makes this test binary's child the run that is
    /// killed: the directory its stream is in.
    const CHILD: &str = "ATOMOS_RECORD_STREAM_CHILD";

    /// Each test's last attempt's status in `stream`, by its id.
    fn last_attempts(stream: &str) -> BTreeMap<String, (u64, String)> {
        stream
            .lines()
            .map(|line| atomos_json::from_str::<Value>(line).expect("a record a line"))
            .filter(|event| event["event"] == "attempt.finished")
            .map(|event| {
                let text = |key: &str| event[key].as_str().expect("said").to_owned();
                (
                    text("testId"),
                    (event["attempt"].as_u64().expect("numbered"), text("status")),
                )
            })
            .collect()
    }

    /// The tests of the CTRF document at `path`, each its status by its id.
    fn statuses(path: &Path) -> BTreeMap<String, String> {
        let text = std::fs::read_to_string(path).expect("written");
        let document: Value = atomos_json::from_str(&text).expect("JSON");
        document["results"]["tests"]
            .as_array()
            .expect("tests")
            .iter()
            .map(|test| {
                let text = |key: &str| test[key].as_str().expect("said").to_owned();
                (text("testId"), text("status"))
            })
            .collect()
    }

    /// The stream and the CTRF document `recording` writes in `run`.
    fn both(run: &Path) -> (Recording, PathBuf, PathBuf) {
        let (events, document) = (run.join("events.jsonl"), run.join("ctrf.json"));
        let recording = Recording::new(
            &[
                Report {
                    format: ReportFormat::Events,
                    file: events.clone(),
                },
                Report {
                    format: ReportFormat::Ctrf,
                    file: document.clone(),
                },
            ],
            SystemTime::now(),
        )
        .expect("begun");
        (recording, events, document)
    }

    #[test]
    fn a_claim_heard_otherwise_than_recorded_ends_on_an_attempt_the_record_s() {
        let run = kept_run();
        let (recording, events, document) = both(run.path());
        let first = subject(run.path()).first(&answered());
        let entry = |id: &str| {
            first
                .iter()
                .find(|entry| entry.conclusion.claim == id)
                .cloned()
                .expect("answered")
        };
        // Heard failing while a flood was asked, then holding, as recorded:
        // two attempts, each said once however often it was heard.
        let held = entry("system:hostname/live");
        let flooded = held
            .clone()
            .concluded(Verdict::Failed, "nothing answered while flooded");
        for heard in [&flooded, &flooded, &held, &held] {
            recording.heard(Some(heard.clone()));
        }
        // Heard holding, recorded failed: the record's word a third attempt.
        let failed = entry("tests:forwarding-off");
        recording.heard(Some(failed.clone().concluded(Verdict::Held, "")));
        recording.add(first.clone()).expect("written");
        // Heard once its execution ended: nothing more said of it.
        recording.heard(Some(flooded));
        recording.finished().expect("closed");
        let stream = std::fs::read_to_string(&events).expect("written");
        assert_eq!(read(&stream), Ok(Ended::Complete));
        let last = last_attempts(&stream);
        assert_eq!(last[&held.test_id()].0, 2);
        assert_eq!(last[&failed.test_id()].0, 2);
        assert!(
            last.iter()
                .filter(|(id, _)| ![held.test_id(), failed.test_id()].contains(id))
                .all(|(_, (attempt, _))| *attempt == 1)
        );
        // Each test's last attempt is the document's word on it.
        let said: BTreeMap<String, String> = last
            .into_iter()
            .map(|(id, (_, status))| (id, status))
            .collect();
        assert_eq!(said, statuses(&document));
    }

    #[test]
    fn what_was_heard_of_a_machine_stopped_midway_is_taken_into_the_record() {
        let run = kept_run();
        let (recording, events, document) = both(run.path());
        let first = subject(run.path()).first(&answered());
        let failed = first
            .iter()
            .find(|entry| entry.verdict() == Verdict::Failed)
            .cloned()
            .expect("one failed");
        recording.heard(Some(failed.clone()));
        // A failed claim heard says why its test failed, before the record
        // took it in.
        assert!(recording.failed("gw"));
        // Another machine's fault takes none of gw's in; gw's own does,
        // before the error said of it.
        recording.fault("dmz", "it did not start").expect("written");
        assert_eq!(recording.record().entries, Vec::<Entry>::new());
        recording
            .fault("gw", "its console closed")
            .expect("written");
        assert_eq!(recording.record().entries, vec![failed.clone()]);
        // What was heard afterwards, the run's end takes in.
        let held = first
            .iter()
            .find(|entry| entry.verdict() == Verdict::Held)
            .cloned()
            .expect("one held");
        recording.heard(Some(held.clone()));
        recording.finished().expect("closed");
        assert_eq!(recording.record().entries, vec![failed, held]);
        let stream = std::fs::read_to_string(&events).expect("written");
        assert_eq!(read(&stream), Ok(Ended::Complete));
        let order: Vec<String> = stream
            .lines()
            .map(|line| atomos_json::from_str::<Value>(line).expect("a record a line"))
            .map(|event| event["event"].as_str().expect("an event").to_owned())
            .collect();
        assert_eq!(
            order,
            [
                "stream.started",
                "attempt.finished",
                "run.error",
                "attempt.attachment",
                "execution.finished",
                "run.error",
                "attempt.finished",
                "execution.finished",
                "stream.finished",
            ]
        );
        let said: BTreeMap<String, String> = last_attempts(&stream)
            .into_iter()
            .map(|(id, (_, status))| (id, status))
            .collect();
        assert_eq!(said, statuses(&document));
    }

    #[test]
    fn a_test_recorded_twice_is_ended_once() {
        // Technique: a repeated input. Oracle: CTRF Stream's lifecycle
        // (§6): an execution finishes once.
        let run = kept_run();
        let (recording, events, _) = both(run.path());
        let first = subject(run.path()).first(&answered());
        recording.add(first.clone()).expect("written");
        recording.add(first.clone()).expect("written");
        recording.finished().expect("closed");
        let stream = std::fs::read_to_string(&events).expect("written");
        assert_eq!(read(&stream), Ok(Ended::Complete));
        assert_eq!(
            stream.matches("\"event\":\"execution.finished\"").count(),
            first.len()
        );
    }

    #[test]
    fn every_event_stream_asked_for_is_written_alike() {
        let run = kept_run();
        let files = [run.path().join("one.jsonl"), run.path().join("two.jsonl")];
        let recording = Recording::new(
            &files.clone().map(|file| Report {
                format: ReportFormat::Events,
                file,
            }),
            SystemTime::now(),
        )
        .expect("begun");
        recording
            .add(subject(run.path()).first(&answered()))
            .expect("written");
        recording.finished().expect("closed");
        let [one, two] = files.map(|file| std::fs::read_to_string(file).expect("written"));
        assert_eq!(read(&one), Ok(Ended::Complete));
        assert_eq!(one, two);
    }

    /// A writer that takes a stream's opening record, flushed, and then
    /// refuses every byte: a disk that filled once the run began.
    #[derive(Default)]
    struct FilledOnceBegun {
        begun: bool,
    }

    impl std::io::Write for FilledOnceBegun {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.begun {
                return Err(std::io::Error::from(std::io::ErrorKind::StorageFull));
            }
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.begun = true;
            Ok(())
        }
    }

    #[test]
    fn an_event_stream_whose_first_record_cannot_be_written_is_refused_by_its_name() {
        // Technique: fault injection. Oracle: the kernel's /dev/full, which
        // opens for writing and refuses every write with ENOSPC.
        let full = Path::new("/dev/full");
        let Err(refused) = Events::begun(full, "run", SystemTime::now()) else {
            panic!("/dev/full took the stream's opening record");
        };
        assert_eq!(refused.to_string(), "writing the event stream /dev/full");
    }

    #[test]
    fn an_event_stream_that_cannot_be_written_is_said_by_the_next_report() {
        let run = kept_run();
        let path = run.path().join("events.jsonl");
        let recording = Recording::new(
            &[Report {
                format: ReportFormat::Events,
                file: path.clone(),
            }],
            SystemTime::now(),
        )
        .expect("begun");
        // The disk filled under it once it began: what it writes goes
        // nowhere.
        if let Some(events) = recording.streams.borrow_mut().first_mut() {
            let filled: Box<dyn std::io::Write + Send> = Box::new(FilledOnceBegun::default());
            events.stream = atomos_test_record::stream::Stream::begun(
                filled,
                "run",
                &crate::testing::record::tool(),
                SystemTime::now(),
            )
            .expect("begun");
        }
        let entries = subject(run.path()).first(&answered());
        // Heard while a machine is watched, where nothing can be said back.
        recording.heard(entries.first().cloned());
        recording.heard(None);
        let refused = recording.add(Vec::new()).expect_err("said now");
        assert_eq!(
            refused.to_string(),
            format!("writing the event stream {}", path.display())
        );
        // Said once; the next entry's own write is refused again.
        let refused = recording.add(entries).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            format!("writing the event stream {}", path.display())
        );
        assert!(recording.fault("gw", "x").is_err());
        assert!(recording.finished().is_err());
    }

    #[test]
    fn a_run_killed_midway_leaves_every_line_it_said_and_no_end() {
        if let Some(directory) = std::env::var_os(CHILD) {
            // The run: its first round recorded, said so, and then killed
            // while it waits on the next.
            let directory = PathBuf::from(directory);
            let recording = Recording::new(
                &[Report {
                    format: ReportFormat::Events,
                    file: directory.join("events.jsonl"),
                }],
                SystemTime::now(),
            )
            .expect("begun");
            let entries = subject(&directory).first(&answered());
            recording.add(entries).expect("recorded");
            std::fs::write(directory.join("begun"), b"").expect("said");
            #[expect(
                clippy::disallowed_methods,
                reason = "the run holds still once it said it began, to be killed mid-way by the test: nothing ends it but the kill"
            )]
            std::thread::sleep(Timeout::Answer.duration());
            return;
        }
        let directory = tempfile::Builder::new()
            .prefix("atomos-record-killed-")
            .tempdir()
            .expect("a directory of the test's own");
        let mut child = atomos_testkit::run::test_started(
            "testing::record::stream::tests::a_run_killed_midway_leaves_every_line_it_said_and_no_end",
            CHILD,
            directory.path(),
        )
        .expect("started");
        // Its word that it began: the file's making in its directory
        // (`inotify(7)`), after every line of its round was written; or its
        // end before it (its pidfd).
        let begun = directory.path().join("begun");
        let deadline = std::time::Instant::now() + Timeout::Start.duration();
        let mut beginning = atomos_testkit::watched::Growth::watched(&begun, Some(child.id()));
        while !begun.exists() {
            assert!(
                beginning.awaited(deadline),
                "the run recorded nothing within {:?}, or ended first",
                Timeout::Start
            );
        }
        let pid = atomos_syscall_process::process::Pid::from_child(child.id()).expect("a process");
        atomos_syscall_process::process::kill_process(
            pid,
            atomos_syscall_process::process::Signal::TERM,
        )
        .expect("signalled");
        assert!(
            atomos_testkit::run::ended(&child, Timeout::Answer).expect("waited for"),
            "it did not end"
        );
        let status = atomos_testkit::run::reaped(&mut child, Timeout::Answer).expect("its status");
        // Ended by the signal, SIGTERM's 15: nothing of its own closed it.
        assert_eq!(
            std::os::unix::process::ExitStatusExt::signal(&status),
            Some(15)
        );
        let stream = std::fs::read_to_string(directory.path().join("events.jsonl")).expect("left");
        assert_eq!(read(&stream), Ok(Ended::Incomplete));
        assert!(stream.ends_with('\n'), "every line whole");
        let finished = stream
            .lines()
            .filter(|line| line.contains("\"event\":\"execution.finished\""))
            .count();
        assert_eq!(finished, 10, "every claim of the round it recorded");
    }
}
