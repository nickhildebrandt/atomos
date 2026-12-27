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
//! took it in, the files kept of it where any were and its execution's end
//! (`attempt.attachment`, `execution.finished`), its ids made of the run's
//! and the test's; what stopped a machine's test is a `run.error`; the
//! run's end closes it (`stream.finished`). The test objects' fields are
//! CTRF's, as [`crate::ctrf`] writes them. An attachment's path is
//! absolute, as the run kept the file: resolved against nothing (§7.5).

use std::io::Write;
use std::time::SystemTime;

use atomos_json::{Map, Value, json};

use crate::{Entry, Fault, Record, Tool, ctrf, milliseconds};

/// An event stream being written to `W`.
#[derive(Debug)]
pub struct Stream<W: Write> {
    out: W,
    run: String,
    started: u64,
}

impl<W: Write> Stream<W> {
    /// The stream of `tool`'s run `run` written to `out`, begun `now`: its
    /// opening record written.
    ///
    /// # Errors
    ///
    /// Where `out` cannot be written.
    pub fn begun(out: W, run: &str, tool: &Tool, now: SystemTime) -> Result<Self, std::io::Error> {
        let mut stream = Self {
            out,
            run: run.to_owned(),
            started: milliseconds(now),
        };
        stream.said(&json!({
            "event": "stream.started",
            "timestamp": timestamp(now),
            "streamVersion": ctrf::VERSION,
            "runId": stream.run,
            "tool": ctrf::tool(tool),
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
    ///
    /// # Errors
    ///
    /// Where the stream cannot be written.
    pub fn attempt(
        &mut self,
        entry: &Entry,
        attempt: u32,
        now: SystemTime,
    ) -> Result<(), std::io::Error> {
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

    /// `entry`'s execution ended, its last attempt `attempt`'s: the files
    /// kept of it, and its end.
    ///
    /// # Errors
    ///
    /// Where the stream cannot be written.
    pub fn ended(
        &mut self,
        entry: &Entry,
        attempt: u32,
        now: SystemTime,
    ) -> Result<(), std::io::Error> {
        let (execution, attempted) = self.ids(entry, attempt);
        let test = ctrf::test(entry);
        let field = |key: &str| test.get(key).cloned();
        // The files kept, before the execution's end, after which none may
        // be said of it (§7.5).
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
    ///
    /// # Errors
    ///
    /// Where the stream cannot be written.
    pub fn fault(&mut self, fault: &Fault, now: SystemTime) -> Result<(), std::io::Error> {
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
    ///
    /// # Errors
    ///
    /// Where the stream cannot be written.
    pub fn closed(&mut self, record: &Record, now: SystemTime) -> Result<(), std::io::Error> {
        self.said(&json!({
            "event": "stream.finished",
            "timestamp": timestamp(now),
            "runId": self.run,
            "start": self.started,
            "stop": record.stopped_ms,
        }))
    }

    /// One record, on a line of its own, flushed at once.
    fn said(&mut self, event: &Value) -> Result<(), std::io::Error> {
        let mut line = event.to_string();
        line.push('\n');
        self.out
            .write_all(line.as_bytes())
            .and_then(|()| self.out.flush())
    }
}

/// When an event was seen, as RFC 3339 says it (§7: `timestamp`).
fn timestamp(now: SystemTime) -> String {
    crate::utc(crate::moment(milliseconds(now)))
}
