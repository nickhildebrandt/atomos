// SPDX-License-Identifier: Apache-2.0

//! The record as it happens: CTRF Stream 0.4.0 (`spec/ctrf-stream.md` of
//! CTRF's repository), the companion of JSON lines CTRF released with 0.4.0
//! -- an event a line, each written and flushed as it happens, so that a run
//! stopped midway leaves every claim it answered and no closing record
//! (§5.3, §5.5: a stream without `stream.finished` is incomplete).
//!
//! The run opens it (`stream.started`); each claim is said as it is
//! answered, an attempt (`attempt.finished`, with what that answer was
//! asked, its raw answer and when, under `extra`), and again, a further
//! attempt, where a later answer or the record's last word on it says
//! otherwise -- the last attempt is the record's -- and once the record
//! took it in, the evidence kept of it where any was and its execution's end
//! (`attempt.attachment`, `execution.finished`), its ids made of the run's
//! and the test's; what stopped a machine's test is a `run.error`; the
//! run's end closes it (`stream.finished`). The test objects' fields are
//! CTRF's, as [`super::ctrf`] writes them. An attachment's path is
//! absolute, as the run kept the file: resolved against nothing (§7.5).

use std::io::Write as _;
use std::path::Path;
use std::time::SystemTime;

use anyhow::{Context as _, Error};
use atomos_json::{Map, Value, json};

use super::{Entry, Fault, Record, ctrf, milliseconds};

/// An event stream being written.
pub(super) struct Stream {
    file: std::fs::File,
    /// Where it is, for what is said when it cannot be written.
    path: std::path::PathBuf,
    run: String,
    started: u64,
}

impl Stream {
    /// The stream at `path` of the run `run`, begun `now`: the file made
    /// anew and its opening record written.
    pub(super) fn begun(path: &Path, run: &str, now: SystemTime) -> Result<Self, Error> {
        let file = std::fs::File::create(path)
            .with_context(|| format!("making the event stream {}", path.display()))?;
        let mut stream = Self {
            file,
            path: path.to_path_buf(),
            run: run.to_owned(),
            started: milliseconds(now),
        };
        stream.said(&json!({
            "event": "stream.started",
            "timestamp": timestamp(now),
            "streamVersion": ctrf::VERSION,
            "runId": stream.run,
            "tool": ctrf::tool(),
            "start": stream.started,
        }))?;
        Ok(stream)
    }

    /// The ids of `entry`'s execution and of its attempt `attempt`.
    fn ids(&self, entry: &Entry, attempt: u32) -> (String, String) {
        let execution = format!("{}/{}", self.run, entry.test_id());
        let attempt = format!("{execution}/{attempt}");
        (execution, attempt)
    }

    /// An answer of `entry`'s claim, its attempt numbered `attempt`:
    /// finished, as `entry` says it came out.
    pub(super) fn attempt(
        &mut self,
        entry: &Entry,
        attempt: u32,
        now: SystemTime,
    ) -> Result<(), Error> {
        let (execution, attempted) = self.ids(entry, attempt);
        let test = ctrf::test(entry);
        let field = |key: &str| test.get(key).cloned();
        let mut finished = Map::new();
        for (key, value) in [
            ("event", Some(Value::from("attempt.finished"))),
            ("timestamp", Some(Value::from(timestamp(now)))),
            ("runId", Some(Value::from(self.run.as_str()))),
            ("testId", field("testId")),
            ("executionId", Some(Value::from(execution.as_str()))),
            ("attemptId", Some(Value::from(attempted.as_str()))),
            ("attempt", Some(Value::from(attempt))),
            ("name", field("name")),
            ("status", field("status")),
            ("rawStatus", field("rawStatus")),
            ("duration", field("duration")),
            ("message", field("message")),
            ("assertionFailures", field("assertionFailures")),
            // The attempt's own evidence (roadmap M0.268): what was asked,
            // the raw answer and when, as this answer said them.
            ("extra", field("extra")),
        ] {
            if let Some(value) = value {
                finished.insert(key.to_owned(), value);
            }
        }
        self.said(&Value::Object(finished))
    }

    /// `entry`'s execution ended, its last attempt `attempt`'s: the evidence
    /// kept of it, and its end.
    pub(super) fn ended(
        &mut self,
        entry: &Entry,
        attempt: u32,
        now: SystemTime,
    ) -> Result<(), Error> {
        let (execution, attempted) = self.ids(entry, attempt);
        let test = ctrf::test(entry);
        let field = |key: &str| test.get(key).cloned();
        // The evidence kept, before the execution's end, after which none
        // may be said of it (§7.5).
        if let Some(attachments) = field("attachments") {
            self.said(&json!({
                "event": "attempt.attachment",
                "timestamp": timestamp(now),
                "runId": self.run,
                "testId": field("testId"),
                "executionId": execution,
                "attemptId": attempted,
                "attempt": attempt,
                "attachments": attachments,
            }))?;
        }
        let mut ended = Map::new();
        for (key, value) in [
            ("event", Some(Value::from("execution.finished"))),
            ("timestamp", Some(Value::from(timestamp(now)))),
            ("runId", Some(Value::from(self.run.as_str()))),
            ("testId", field("testId")),
            ("executionId", Some(Value::from(execution.as_str()))),
            ("attemptId", Some(Value::from(attempted.as_str()))),
            ("attempt", Some(Value::from(attempt))),
            ("name", field("name")),
            ("suite", field("suite")),
            ("filePath", field("filePath")),
            ("line", field("line")),
            ("parameters", field("parameters")),
            ("extra", field("extra")),
        ] {
            if let Some(value) = value {
                ended.insert(key.to_owned(), value);
            }
        }
        self.said(&Value::Object(ended))
    }

    /// What stopped a machine's test, as an error of the run's.
    pub(super) fn fault(&mut self, fault: &Fault, now: SystemTime) -> Result<(), Error> {
        self.said(&json!({
            "event": "run.error",
            "timestamp": timestamp(now),
            "runId": self.run,
            "errors": [{
                "message": format!("{}: {}", fault.machine, fault.message),
                "extra": { ctrf::EXTRA: { "machine": fault.machine } },
            }],
        }))
    }

    /// The run ended: the closing record, the last.
    pub(super) fn closed(&mut self, record: &Record, now: SystemTime) -> Result<(), Error> {
        self.said(&json!({
            "event": "stream.finished",
            "timestamp": timestamp(now),
            "runId": self.run,
            "start": self.started,
            "stop": record.stopped_ms,
        }))
    }

    /// One record, on a line of its own, flushed at once.
    fn said(&mut self, event: &Value) -> Result<(), Error> {
        let mut line = event.to_string();
        line.push('\n');
        self.file
            .write_all(line.as_bytes())
            .and_then(|()| self.file.flush())
            .with_context(|| format!("writing the event stream {}", self.path.display()))
    }
}

/// When an event was seen, as RFC 3339 says it (§7: `timestamp`).
fn timestamp(now: SystemTime) -> String {
    atomos_engine::moment::recorded(now)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::{Path, PathBuf};
    use std::time::SystemTime;

    use atomos_json::Value;
    use atomos_report_oracles::stream::{Ended, read};
    use atomos_testkit::timeout::Timeout;
    use proptest::prelude::proptest;

    use crate::command_line::arguments::{Report, ReportFormat};
    use crate::testing::record::tests::{answered, kept_run, records, streamed, subject};
    use crate::testing::record::{Entry, Outcome, Recording};

    /// The variable that makes this test binary's child the run that is
    /// killed: the directory its stream is in.
    const CHILD: &str = "ATOMOS_RECORD_STREAM_CHILD";

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_record_streamed_is_a_complete_stream_of_each_test_once(record in records()) {
            let directory = tempfile::Builder::new()
                .prefix("atomos-record-stream-")
                .tempdir()
                .expect("a directory of the test's own");
            let stream = streamed(&record, directory.path());
            proptest::prop_assert_eq!(read(&stream), Ok(Ended::Complete));
            let events: Vec<Value> = stream
                .lines()
                .map(|line| atomos_json::from_str(line).expect("a record a line"))
                .collect();
            let count = |event: &str| events.iter().filter(|said| said["event"] == event).count();
            proptest::prop_assert_eq!(count("execution.finished"), record.entries.len());
            proptest::prop_assert_eq!(count("attempt.finished"), record.entries.len());
            proptest::prop_assert_eq!(
                count("attempt.attachment"),
                record.entries.iter().filter(|entry| !entry.evidence.is_empty()).count()
            );
            proptest::prop_assert_eq!(count("run.error"), record.faults.len());
            // Every record of the run's, and each execution its test's.
            for event in &events {
                proptest::prop_assert_eq!(&event["runId"], &Value::from(record.run.as_str()));
            }
            let ids: BTreeSet<&str> = events
                .iter()
                .filter_map(|said| said["executionId"].as_str())
                .collect();
            proptest::prop_assert_eq!(ids.len(), record.entries.len());
        }
    }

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
                .find(|entry| entry.id == id)
                .cloned()
                .expect("answered")
        };
        // Heard failing while a flood was asked, then holding, as recorded:
        // two attempts, each said once however often it was heard.
        let held = entry("system:hostname/live");
        let flooded = Entry {
            outcome: Outcome::Failed,
            reason: "nothing answered while flooded".to_owned(),
            ..held.clone()
        };
        for heard in [&flooded, &flooded, &held, &held] {
            recording.heard(Some(heard.clone()));
        }
        // Heard holding, recorded failed: the record's word a third attempt.
        let failed = entry("tests:forwarding-off");
        recording.heard(Some(Entry {
            outcome: Outcome::Held,
            reason: String::new(),
            ..failed.clone()
        }));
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
            .find(|entry| entry.outcome == Outcome::Failed)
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
            .find(|entry| entry.outcome == Outcome::Held)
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
        // The file taken away from under it: what it writes goes nowhere.
        if let Some(stream) = recording.streams.borrow_mut().first_mut() {
            stream.file = std::fs::File::open(&path).expect("opened to read");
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
        let deadline = atomos_testkit::timeout::Deadline::after(Timeout::Start);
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
