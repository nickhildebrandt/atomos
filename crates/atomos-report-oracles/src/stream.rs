// SPDX-License-Identifier: Apache-2.0

//! A CTRF Stream 0.4.0 event stream (<https://github.com/ctrf-io/ctrf>,
//! `spec/ctrf-stream.md`) held to the specification's record,
//! serialization, identity and lifecycle requirements (§6), and each record
//! to its event's schema (Appendix A), written out as [`crate::ctrf`]
//! writes CTRF's: how the stream ended, or the first breach.

use std::collections::BTreeMap;

use atomos_json::Value;

use crate::Breach;
use crate::ctrf::Shape::{
    Count, Filled, Free, Integer, List, Moment, Named, Object, Ordinal, Status, Text, Version,
};
use crate::ctrf::{ENVIRONMENT, Shape, conforms};

/// The fields every event may have, and two it must.
const RUN: (&str, bool, Shape) = ("runId", false, Named);
const TEST: (&str, bool, Shape) = ("testId", false, Named);
const EVENT: (&str, bool, Shape) = ("event", true, Text);
const WHEN: (&str, bool, Shape) = ("timestamp", true, Moment);
const EXTRA: (&str, bool, Shape) = ("extra", false, Free);

const STREAM_STARTED: Shape = Object(
    &[
        RUN,
        EVENT,
        WHEN,
        ("streamVersion", true, Version),
        ("tool", false, Free),
        ("start", false, Integer),
        ("environment", false, ENVIRONMENT),
        EXTRA,
    ],
    false,
);

const EXECUTION: Shape = Object(
    &[
        RUN,
        TEST,
        EVENT,
        WHEN,
        ("executionId", true, Named),
        ("attemptId", false, Named),
        ("attempt", false, Ordinal),
        ("name", true, Named),
        ("description", false, Text),
        ("suite", false, List(&Text, 1)),
        ("tags", false, List(&Text, 0)),
        ("labels", false, Free),
        ("type", false, Text),
        ("parameters", false, Free),
        ("filePath", false, Text),
        ("line", false, Integer),
        ("browser", false, Text),
        ("device", false, Text),
        EXTRA,
    ],
    false,
);

const ATTEMPT_STARTED: Shape = Object(
    &[
        RUN,
        TEST,
        EVENT,
        WHEN,
        ("executionId", true, Named),
        ("attemptId", false, Named),
        ("attempt", false, Ordinal),
        ("name", true, Named),
        ("start", false, Integer),
        ("threadId", false, Text),
        EXTRA,
    ],
    false,
);

const ATTEMPT_FINISHED: Shape = Object(
    &[
        RUN,
        TEST,
        EVENT,
        WHEN,
        ("executionId", true, Named),
        ("attemptId", false, Named),
        ("attempt", false, Ordinal),
        ("name", true, Named),
        ("status", true, Status),
        ("duration", true, Count),
        ("start", false, Integer),
        ("stop", false, Integer),
        ("message", false, Text),
        ("trace", false, Text),
        ("assertionFailures", false, List(&Filled, 1)),
        ("rawStatus", false, Text),
        ("snippet", false, Text),
        ("threadId", false, Text),
        EXTRA,
    ],
    false,
);

const ATTEMPT_OUTPUT: Shape = Object(
    &[
        RUN,
        TEST,
        EVENT,
        WHEN,
        ("executionId", true, Named),
        ("attemptId", true, Named),
        ("attempt", false, Ordinal),
        ("stdout", false, List(&Text, 1)),
        ("stderr", false, List(&Text, 1)),
        EXTRA,
    ],
    false,
);

const ATTEMPT_ATTACHMENT: Shape = Object(
    &[
        RUN,
        TEST,
        EVENT,
        WHEN,
        ("executionId", true, Named),
        ("attemptId", true, Named),
        ("attempt", false, Ordinal),
        ("attachments", true, List(&Free, 1)),
        EXTRA,
    ],
    false,
);

const RUN_ERROR: Shape = Object(
    &[RUN, EVENT, WHEN, ("errors", true, List(&Filled, 1)), EXTRA],
    false,
);

const STREAM_FINISHED: Shape = Object(
    &[
        RUN,
        EVENT,
        WHEN,
        ("start", false, Integer),
        ("stop", false, Integer),
        ("environment", false, ENVIRONMENT),
        EXTRA,
    ],
    false,
);

/// Each event's record: CTRF Stream 0.4.0's normative schema
/// (`spec/ctrf-stream.md` Appendix A), written out, by its event.
fn shape(event: &str) -> Option<Shape> {
    match event {
        "stream.started" => Some(STREAM_STARTED),
        "execution.started" | "execution.finished" => Some(EXECUTION),
        "attempt.started" => Some(ATTEMPT_STARTED),
        "attempt.finished" => Some(ATTEMPT_FINISHED),
        "attempt.output" => Some(ATTEMPT_OUTPUT),
        "attempt.attachment" => Some(ATTEMPT_ATTACHMENT),
        "run.error" => Some(RUN_ERROR),
        "stream.finished" => Some(STREAM_FINISHED),
        _ => None,
    }
}

/// How a conforming stream ends (§6.4).
#[derive(Debug, PartialEq, Eq)]
pub enum Ended {
    /// Closed by `stream.finished`.
    Complete,
    /// Without it: valid, its records usable, nothing finished.
    Incomplete,
}

/// One execution as the stream has said it so far.
#[derive(Default)]
struct Execution {
    finished: bool,
    test: Option<String>,
    name: Option<String>,
    /// Each identified attempt's number, and whether it was started and
    /// finished.
    attempts: BTreeMap<String, (Option<u64>, bool, bool)>,
}

/// A stream, held to CTRF Stream's record, serialization, identity and
/// lifecycle requirements (§6), each record to its schema: how it ended.
///
/// # Errors
///
/// The first breach of them, said with the record it is in.
pub fn read(stream: &str) -> Result<Ended, Breach> {
    let mut records: Vec<&str> = stream.split('\n').collect();
    // A last record with or without its line feed (§6.4).
    if records.last() == Some(&"") {
        records.pop();
    }
    let mut executions: BTreeMap<String, Execution> = BTreeMap::new();
    let mut ended = false;
    for (index, line) in records.iter().enumerate() {
        let at = format!("record {}", index + 1);
        let record: Value = atomos_json::from_str(line)
            .map_err(|error| Breach(format!("{at}: {}", atomos_error::said(&error))))?;
        let event = record["event"].as_str().unwrap_or_default();
        let shape = shape(event).ok_or_else(|| Breach(format!("{at}: no event {event:?}")))?;
        conforms(&record, shape, &at)?;
        if ended {
            return Err(Breach(format!("{at}: after the stream was closed")));
        }
        if (index == 0) != (event == "stream.started") {
            return Err(Breach(format!(
                "{at}: stream.started is the first and only opening"
            )));
        }
        let text = |key: &str| record[key].as_str().map(str::to_owned);
        match event {
            "stream.started" | "run.error" => continue,
            "stream.finished" => {
                if let Some((id, _)) = executions.iter().find(|(_, one)| !one.finished) {
                    return Err(Breach(format!("{at}: closed with {id} not finished")));
                }
                ended = true;
                continue;
            }
            "attempt.output"
                if record.get("stdout").is_some() == record.get("stderr").is_some() =>
            {
                return Err(Breach(format!("{at}: one of stdout and stderr")));
            }
            _ => {}
        }
        let id = text("executionId").unwrap_or_default();
        let seen = executions.contains_key(&id);
        let execution = executions.entry(id.clone()).or_default();
        if execution.finished {
            return Err(Breach(format!("{at}: {event} of {id}, finished already")));
        }
        if event == "execution.started" && seen {
            return Err(Breach(format!("{at}: {id} started late or twice")));
        }
        for (key, known) in [
            ("testId", &mut execution.test),
            ("name", &mut execution.name),
        ] {
            match (text(key), known.as_ref()) {
                (Some(said), Some(known)) if &said != known => {
                    return Err(Breach(format!(
                        "{at}: {key} {said} of {id}, which is {known}"
                    )));
                }
                (Some(said), None) => *known = Some(said),
                _ => {}
            }
        }
        if let Some(attempt) = text("attemptId") {
            let number = record["attempt"].as_u64();
            let others = execution.attempts.iter().any(|(other, (known, ..))| {
                *other != attempt && number.is_some() && *known == number
            });
            let (known, started, finished) = execution.attempts.entry(attempt.clone()).or_default();
            if others || (number.is_some() && known.is_some() && *known != number) {
                return Err(Breach(format!(
                    "{at}: attempt {attempt} numbered otherwise"
                )));
            }
            *known = known.or(number);
            match event {
                "attempt.started" if *started || *finished => {
                    return Err(Breach(format!(
                        "{at}: {attempt} started twice or after its end"
                    )));
                }
                "attempt.started" => *started = true,
                "attempt.finished" if *finished => {
                    return Err(Breach(format!("{at}: {attempt} finished twice")));
                }
                "attempt.finished" => *finished = true,
                _ => {}
            }
        }
        if event == "execution.finished" {
            execution.finished = true;
        }
    }
    match records.first() {
        None => Err(Breach("no stream.started".to_owned())),
        Some(_) if ended => Ok(Ended::Complete),
        Some(_) => Ok(Ended::Incomplete),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Ended, read};
    use crate::Breach;

    /// A stream example of CTRF's own.
    fn example(name: &str) -> String {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/ctrf/stream")
            .join(name);
        std::fs::read_to_string(path).expect("vendored")
    }

    #[test]
    fn the_checker_takes_every_stream_of_the_specification_s() {
        for name in [
            "basic.jsonl",
            "diagnostics.jsonl",
            "outcome-only.jsonl",
            "parallel.jsonl",
            "retry.jsonl",
        ] {
            assert_eq!(read(&example(name)), Ok(Ended::Complete), "{name}");
        }
        // An attempt's own id is optional where it is neither output nor an
        // attachment (Appendix A): the same stream without any is complete.
        let basic = example("basic.jsonl");
        let mut anonymous = String::new();
        for line in basic.lines() {
            let at = line.find(",\"attemptId\":").unwrap_or(line.len());
            let end = line[at..]
                .match_indices('"')
                .nth(3)
                .map_or(at, |(quote, _)| at + quote + 1);
            anonymous.push_str(&line[..at]);
            anonymous.push_str(&line[end..]);
            anonymous.push('\n');
        }
        assert!(!anonymous.contains("attemptId"), "{anonymous}");
        assert_eq!(read(&anonymous), Ok(Ended::Complete));
        let interrupted = example("interrupted.jsonl");
        assert_eq!(read(&interrupted), Ok(Ended::Incomplete));
        // Without its last line feed, as a stream cut off may end.
        assert_eq!(
            read(interrupted.trim_end_matches('\n')),
            Ok(Ended::Incomplete)
        );
    }

    #[test]
    fn the_checker_refuses_each_breach_of_the_specification() {
        let interrupted = example("interrupted.jsonl");
        let basic = example("basic.jsonl");
        let lines: Vec<&str> = basic.lines().collect();
        let joined = |lines: &[&str]| lines.join("\n") + "\n";
        let first_finished = lines
            .iter()
            .position(|line| line.contains("\"execution.finished\""))
            .expect("an execution finished");
        let attachment = lines[first_finished]
            .replace("\"execution.finished\"", "\"attempt.attachment\"")
            .replacen('}', ",\"attachments\":[{\"name\":\"a\"}]}", 1);
        let breaches: Vec<(&str, String)> = vec![
            ("a record after the close", basic.clone() + lines[1] + "\n"),
            ("a second opening", joined(&[lines[0], lines[0]])),
            ("no opening", joined(&lines[1..])),
            ("a blank line", joined(&[lines[0], "", lines[1]])),
            (
                "a field of nobody's",
                joined(&[lines[0], &lines[1].replacen('{', "{\"claim\":1,", 1)]),
            ),
            (
                "a status of nobody's",
                basic.replacen("\"status\":\"passed\"", "\"status\":\"held\"", 1),
            ),
            (
                "an execution finished twice",
                joined(
                    &[
                        &lines[..=first_finished],
                        &[lines[first_finished]],
                        &lines[first_finished + 1..],
                    ]
                    .concat(),
                ),
            ),
            (
                "evidence after its execution's end",
                joined(
                    &[
                        &lines[..=first_finished],
                        &[attachment.as_str()],
                        &lines[first_finished + 1..],
                    ]
                    .concat(),
                ),
            ),
            (
                "closed with an execution unfinished",
                interrupted.clone()
                    + "{\"event\":\"stream.finished\",\"timestamp\":\"2026-12-19T22:13:21Z\"}\n",
            ),
            (
                "a record over two lines",
                basic.replacen(",\"timestamp\"", ",\n\"timestamp\"", 1),
            ),
            (
                "an event of nobody's",
                joined(&[
                    lines[0],
                    "{\"event\":\"claim.held\",\"timestamp\":\"2026-12-19T22:13:21Z\"}",
                ]),
            ),
            ("nothing at all", String::new()),
        ];
        for (what, stream) in breaches {
            assert!(read(&stream).is_err(), "{what} taken: {stream}");
        }
    }

    #[test]
    fn each_breach_of_an_execution_s_lifecycle_is_said_for_what_it_is() {
        let basic = example("basic.jsonl");
        let lines: Vec<&str> = basic.lines().collect();
        let joined = |lines: &[&str]| lines.join("\n") + "\n";
        let started = lines[1].replace("\"attempt.started\"", "\"execution.started\"");
        assert_eq!(
            read(&joined(&[lines[0], lines[1], &started, lines[2]])),
            Err(Breach(
                "record 3: example-execution-1 started late or twice".to_owned()
            ))
        );
        assert_eq!(
            read(&joined(&[lines[0], lines[1], lines[2], lines[2]])),
            Err(Breach(
                "record 4: example-execution-1-attempt-1 finished twice".to_owned()
            ))
        );
        // The identities of one execution agree, and its output says one
        // stream or the other.
        let retry = example("retry.jsonl");
        assert!(read(&retry.replacen("\"attempt\":2", "\"attempt\":1", 1)).is_err());
        assert!(
            read(&retry.replacen(
                "\"name\":\"retries then passes\"",
                "\"name\":\"another\"",
                2
            ))
            .is_err()
        );
        let diagnostics = example("diagnostics.jsonl");
        assert!(
            read(&diagnostics.replacen(
                "\"stdout\":[\"Starting API test\",\"Sending request to /health\"]",
                "\"stdout\":[\"a\"],\"stderr\":[\"b\"]",
                1
            ))
            .is_err()
        );
        let started = lines
            .iter()
            .position(|line| line.contains("\"attempt.started\""))
            .expect("an attempt started");
        assert!(
            read(&joined(
                &[&lines[..=started], &[lines[started]], &lines[started + 1..]].concat()
            ))
            .is_err(),
            "an attempt started twice"
        );
    }
}
