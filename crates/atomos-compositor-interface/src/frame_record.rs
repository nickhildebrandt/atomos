// SPDX-License-Identifier: Apache-2.0

//! The compositor's own frame records (desktop-quality FL-15, decision
//! 0225): what the compositor will write (roadmap M22.6) of each frame its frame clock
//! dispatched, and what the fluidity harness reads and holds to the
//! kernel's trace -- one definition, which both depend on (CONTRIBUTING
//! §5d rule 4).
//!
//! The compositor keeps a record of each frame its frame clock dispatched
//! -- in a ring of the last 4,096 frames on its debug Varlink interface,
//! which roadmap M22.6 builds -- and the harness saves what the ring holds
//! after a run, one JSON object a line, the object as Varlink carries it.
//! Its fields are the frame clock's own (`atomos-compositor`'s
//! `frame_clock::Target` and `frame_clock::Presentation`), all times in
//! microseconds of `CLOCK_MONOTONIC`, the trace's clock:
//!
//! | Field | What it is |
//! | --- | --- |
//! | `output` | the CRTC's index, as DRM's events name it |
//! | `frame` | the frame clock's count (`Target::count`) |
//! | `target_sequence` | the blank it aimed at, or `null` |
//! | `target_us` | the presentation it aimed at (`Target::presentation_time_us`), or `null` |
//! | `deadline_us` | by when it had to be submitted (`Target::deadline_us`), or `null` |
//! | `dispatch_us` | when it was dispatched |
//! | `lateness_us` | how far after the clock's ready time that was |
//! | `cpu_us` | how long drawing it took on the processor |
//! | `gpu_us` | how long on the GPU, where a timer query said, or `null` |
//! | `submit_us` | when its commit was submitted, or `null` where nothing changed and nothing was committed |
//! | `presented` | the page flip's report, or `null` where it was not shown |
//! | `missed` | whether it was shown later than the blank it aimed at, or `null` where it was not shown |
//! | `planes` | the KMS planes it was shown on, by object id, or `null` |
//! | `rejected` | why each element was refused a plane of its own and composited, or `null` |
//!
//! and `presented` holds `sequence`, the blank it latched at as the flip's
//! event said it, `time_us`, the blank's time (`Presentation::time_us`),
//! `vsync` and `zero_copy` as the presentation reported them -- the fields
//! desktop-quality FL-15 decides for a frame's statistics. A field
//! another than these is refused, as one missing is -- a `null` is written
//! out, never left out.

use serde::{Deserialize, Serialize};

/// One frame's record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    /// The CRTC's index.
    pub output: u32,
    /// The frame clock's count.
    pub frame: u64,
    /// The blank it aimed at.
    #[serde(deserialize_with = "Option::deserialize")]
    pub target_sequence: Option<u32>,
    /// The presentation aimed at, in microseconds.
    #[serde(deserialize_with = "Option::deserialize")]
    pub target_us: Option<i64>,
    /// By when it had to be submitted, in microseconds.
    #[serde(deserialize_with = "Option::deserialize")]
    pub deadline_us: Option<i64>,
    /// When it was dispatched, in microseconds.
    pub dispatch_us: i64,
    /// How far after the clock's ready time it was dispatched, in
    /// microseconds.
    pub lateness_us: i64,
    /// Its drawing on the processor, in microseconds.
    pub cpu_us: i64,
    /// Its drawing on the GPU, in microseconds, where it was measured.
    #[serde(deserialize_with = "Option::deserialize")]
    pub gpu_us: Option<i64>,
    /// When its commit was submitted, in microseconds; none where nothing
    /// was committed.
    #[serde(deserialize_with = "Option::deserialize")]
    pub submit_us: Option<i64>,
    /// What its page flip reported; none where it was not shown.
    #[serde(deserialize_with = "Option::deserialize")]
    pub presented: Option<Presented>,
    /// Whether it was shown later than the blank it aimed at; none where
    /// it was not shown.
    #[serde(deserialize_with = "Option::deserialize")]
    pub missed: Option<bool>,
    /// The KMS planes it was shown on, by object id.
    #[serde(deserialize_with = "Option::deserialize")]
    pub planes: Option<Vec<u32>>,
    /// Why each element refused a plane of its own was composited.
    #[serde(deserialize_with = "Option::deserialize")]
    pub rejected: Option<Vec<String>>,
}

/// A page flip's report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Presented {
    /// The blank it latched at.
    pub sequence: u32,
    /// The blank's time, in microseconds.
    pub time_us: i64,
    /// Whether it was synchronised to the blank.
    pub vsync: bool,
    /// Whether a client's buffer was scanned out directly.
    pub zero_copy: bool,
}

/// Why the records do not read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A line is no record.
    #[error("line {line} of the frame records is no record")]
    Malformed {
        /// The line, counting from one.
        line: usize,
        /// What is wrong with it.
        #[source]
        source: atomos_json::Error,
    },
}

/// Read the records, one JSON object a line; empty lines are none.
///
/// # Errors
///
/// [`Error::Malformed`] for a line that is no record.
pub fn read(text: &str) -> Result<Vec<Record>, Error> {
    text.lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
        .map(|(index, line)| {
            atomos_json::from_str(line).map_err(|source| Error::Malformed {
                line: index + 1,
                source,
            })
        })
        .collect()
}

impl Record {
    /// The record as its line, without the line's end.
    #[must_use]
    pub fn json(&self) -> String {
        // A record of integers, booleans and nulls always writes.
        atomos_json::to_string(self).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use atomos_json::{Map, Value};
    use proptest::option;
    use proptest::prelude::{any, proptest};

    use super::{Error, Presented, Record, read};

    /// The fields desktop-quality FL-15 decides for a record, and those of
    /// its `presented`, in the table's order (decision 0225).
    const FIELDS: [&str; 14] = [
        "output",
        "frame",
        "target_sequence",
        "target_us",
        "deadline_us",
        "dispatch_us",
        "lateness_us",
        "cpu_us",
        "gpu_us",
        "submit_us",
        "presented",
        "missed",
        "planes",
        "rejected",
    ];

    /// The fields of a page flip's report.
    const PRESENTED: [&str; 4] = ["sequence", "time_us", "vsync", "zero_copy"];

    /// A record shown at blank 7, every field with a value.
    fn shown() -> Record {
        Record {
            output: 1,
            frame: 2,
            target_sequence: Some(7),
            target_us: Some(70),
            deadline_us: Some(60),
            dispatch_us: 50,
            lateness_us: 3,
            cpu_us: 4,
            gpu_us: Some(5),
            submit_us: Some(55),
            presented: Some(Presented {
                sequence: 7,
                time_us: 70,
                vsync: true,
                zero_copy: false,
            }),
            missed: Some(false),
            planes: Some(vec![31]),
            rejected: Some(vec!["a scaled buffer".to_owned()]),
        }
    }

    /// The keys of a JSON object, in their order.
    fn keys(object: &Value) -> Vec<String> {
        object
            .as_object()
            .map_or_else(Vec::new, |object| object.keys().cloned().collect())
    }

    /// Verifies: R22.31. Technique: partition, a record with every value and one
    /// with none. Oracle: specification, the decision's table of fields:
    /// each is written, a `null` written out and never left out.
    #[test]
    fn a_record_writes_every_field_the_decision_names_and_null_where_it_has_none() {
        let mut expected: Vec<&str> = FIELDS.to_vec();
        expected.sort_unstable();
        let written: Value = atomos_json::from_str(&shown().json()).expect("JSON");
        assert_eq!(keys(&written), expected);
        let mut presented = PRESENTED.to_vec();
        presented.sort_unstable();
        assert_eq!(keys(&written["presented"]), presented);
        let unshown = Record {
            target_sequence: None,
            target_us: None,
            deadline_us: None,
            gpu_us: None,
            submit_us: None,
            presented: None,
            missed: None,
            planes: None,
            rejected: None,
            ..shown()
        };
        let written: Value = atomos_json::from_str(&unshown.json()).expect("JSON");
        assert_eq!(keys(&written), expected);
        assert_eq!(written["presented"], Value::Null);
    }

    /// Verifies: R22.31. Technique: fault injection, each field taken away and
    /// one added. Oracle: specification, decision 0225: "Unknown and
    /// missing fields are refused".
    #[test]
    fn a_record_with_a_field_too_many_or_one_missing_is_refused_by_its_line() {
        let whole: Value = atomos_json::from_str(&shown().json()).expect("JSON");
        for field in FIELDS {
            let mut short: Map<String, Value> = whole.as_object().cloned().expect("an object");
            short.remove(field);
            let line = format!("\n{}", Value::Object(short));
            assert!(
                matches!(read(&line), Err(Error::Malformed { line: 2, .. })),
                "{field} missing"
            );
        }
        let mut long = whole.as_object().cloned().expect("an object");
        long.insert("vrr".to_owned(), Value::Bool(true));
        assert!(matches!(
            read(&Value::Object(long).to_string()),
            Err(Error::Malformed { line: 1, .. })
        ));
        assert_eq!(read("\n  \n").expect("no records"), []);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: R22.31. Technique: property, any record, each field
        /// drawn on its own, so that a writer or reader that swaps or ties
        /// two fields of one type is seen. Oracle: invariant, the line
        /// written reads back as the record it was written from.
        #[test]
        fn any_record_written_reads_back_as_itself(
            output in any::<u32>(),
            frame in any::<u64>(),
            target_sequence in option::of(any::<u32>()),
            [dispatch_us, lateness_us, cpu_us] in any::<[i64; 3]>(),
            [target_us, deadline_us, gpu_us, submit_us] in any::<[Option<i64>; 4]>(),
            presented in option::of(any::<(u32, i64, bool, bool)>()),
            missed in option::of(any::<bool>()),
            planes in option::of(proptest::collection::vec(any::<u32>(), 0..4)),
            rejected in option::of(proptest::collection::vec(".{0,12}", 0..3)),
        ) {
            let record = Record {
                output,
                frame,
                target_sequence,
                target_us,
                deadline_us,
                dispatch_us,
                lateness_us,
                cpu_us,
                gpu_us,
                submit_us,
                presented: presented.map(|(sequence, time_us, vsync, zero_copy)| Presented {
                    sequence,
                    time_us,
                    vsync,
                    zero_copy,
                }),
                missed,
                planes,
                rejected,
            };
            assert_eq!(read(&(record.json() + "\n")).expect("reads"), [record]);
        }
    }
}
