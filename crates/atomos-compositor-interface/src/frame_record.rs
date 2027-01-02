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
//! Until that ring is built, the compositor says the same objects in its
//! journal at debug priority where its detail is debug (decision 0256,
//! amended 2026-12-25; decision 0352): a debug entry of a constant message
//! whose field [`FIELD`] holds them, a line each, and a run reads them
//! from there ([`read_journal`]).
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
//! | `drawn_us` | when the GPU finished drawing it, as its buffer's fences said once it was shown; `null` where they said nothing or a time before its drawing began (a processor-drawn buffer's stub fence) |
//! | `presented` | the page flip's report, or `null` where it was not shown |
//! | `missed` | whether it was shown later than the blank it aimed at, or `null` where it was not shown |
//! | `planes` | the KMS planes it was shown on, by object id, or `null` |
//! | `rejected` | why each element was refused a plane of its own and composited, or `null` |
//! | `profile` | how a frame drawn was drawn, or `null` where it was not |
//! | `pointer_alone_us` | the pointer's moves committed alone on the output's cursor plane since its record before, after they were left to a frame that did not take them -- one that drew nothing, or came too late --, each by its lead to the latch it was committed for; `null` where there were none (decision 0289, amended 2026-12-28) |
//!
//! and `presented` holds `sequence`, the blank it latched at as the flip's
//! event said it, `time_us`, the blank's time (`Presentation::time_us`),
//! `vsync` and `zero_copy` as the presentation reported them -- the fields
//! desktop-quality FL-15 decides for a frame's statistics; and `profile`
//! holds `cpu`, the processor its commit was made on, `run_us`, how long
//! the compositor's thread ran from its dispatch to its commit -- the rest
//! of `cpu_us` it waited --, `render_us`, how much of `cpu_us` its drawing
//! and commit took, and `cpu_khz` and `gpu_mhz`, the processor's and the
//! GPU's clocks as it was committed, each `null` where nothing said it
//! (decision 0225, amended 2026-12-25). A field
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
    /// When the GPU finished drawing it, in microseconds, as its buffer's
    /// fences said; none where they said nothing, or a time before its
    /// drawing began, which is no GPU's end of it (a buffer the processor
    /// drew has the kernel's stub fence, signalled once at boot).
    #[serde(deserialize_with = "Option::deserialize")]
    pub drawn_us: Option<i64>,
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
    /// How it was drawn, where it was.
    #[serde(deserialize_with = "Option::deserialize")]
    pub profile: Option<Profile>,
    /// The leads to their latches of the pointer's moves committed alone
    /// on the output since its record before, after they were left to a
    /// frame, in microseconds: none where there were none.
    #[serde(deserialize_with = "Option::deserialize")]
    pub pointer_alone_us: Option<Vec<i64>>,
}

/// How a frame drawn was drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    /// The processor its commit was made on.
    #[serde(deserialize_with = "Option::deserialize")]
    pub cpu: Option<u32>,
    /// How long the compositor's thread ran from its dispatch to its
    /// commit, in microseconds.
    #[serde(deserialize_with = "Option::deserialize")]
    pub run_us: Option<i64>,
    /// How long its drawing and commit took, in microseconds.
    pub render_us: i64,
    /// The processor's clock as it was committed, in kHz.
    #[serde(deserialize_with = "Option::deserialize")]
    pub cpu_khz: Option<u32>,
    /// The GPU's clock as it was committed, in MHz.
    #[serde(deserialize_with = "Option::deserialize")]
    pub gpu_mhz: Option<u32>,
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

/// The field of the compositor's debug entry that holds its frames'
/// records, one JSON object a line: technical, times and counts alone.
pub const FIELD: &str = "ATOMOS_FRAME_RECORDS";

/// The message of the compositor's debug entry that holds the records in
/// its [`FIELD`].
pub const MESSAGE: &str = "frames' records";

atomos_error::error! {
    /// Why the records do not read.
    #[derive(Debug)]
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
        /// A line of the journal is no entry as `journalctl --output=json`
        /// writes one.
        #[error("line {line} of the journal is no entry")]
        Entry {
            /// The line, counting from one.
            line: usize,
            /// What is wrong with it.
            #[source]
            source: atomos_json::Error,
        },
        /// An entry's [`FIELD`] is no text.
        #[error("the frame records of line {line} of the journal are no text")]
        Unreadable {
            /// The line, counting from one.
            line: usize,
        },
    }
}

/// Read the records in `journal`, as `journalctl --output=json --all`
/// writes the compositor's entries, one JSON object a line: each entry's
/// [`FIELD`] read by [`read`], in their order. An entry without the field
/// holds none; the field's value is read as journalctl writes it, a text,
/// or its bytes where it holds one journalctl does not print.
///
/// # Errors
///
/// [`Error::Entry`] for a line that is no entry, [`Error::Unreadable`] for
/// a field that is no UTF-8 text, and [`read`]'s for the records in it.
pub fn read_journal(journal: &str) -> Result<Vec<Record>, Error> {
    let mut records = Vec::new();
    for (index, line) in journal.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let entry: atomos_json::Value =
            atomos_json::from_str(line).map_err(|source| Error::Entry {
                line: index + 1,
                source,
            })?;
        let Some(value) = entry.get(FIELD) else {
            continue;
        };
        let text = text_of(value).ok_or(Error::Unreadable { line: index + 1 })?;
        records.extend(read(&text)?);
    }
    Ok(records)
}

/// A field's value as `journalctl --output=json` writes it: a text, or an
/// array of its bytes.
fn text_of(value: &atomos_json::Value) -> Option<String> {
    if let Some(text) = value.as_str() {
        return Some(text.to_owned());
    }
    let bytes: Option<Vec<u8>> = value
        .as_array()?
        .iter()
        .map(|byte| byte.as_u64().and_then(|byte| u8::try_from(byte).ok()))
        .collect();
    String::from_utf8(bytes?).ok()
}

/// Read the records, one JSON object a line; empty lines are none, and so
/// is a line that is no JSON object at all. A line that opens an object is
/// a record, read whole.
///
/// # Errors
///
/// [`Error::Malformed`] for a line that opens an object and is no record.
pub fn read(text: &str) -> Result<Vec<Record>, Error> {
    text.lines()
        .enumerate()
        .filter(|(_, line)| line.trim_start().starts_with('{'))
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

    use super::{Error, FIELD, Presented, Profile, Record, read, read_journal};

    /// The fields desktop-quality FL-15 decides for a record, and those of
    /// its `presented`, in the table's order (decision 0225).
    const FIELDS: [&str; 17] = [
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
        "drawn_us",
        "presented",
        "missed",
        "planes",
        "rejected",
        "profile",
        "pointer_alone_us",
    ];

    /// The fields of a page flip's report.
    const PRESENTED: [&str; 4] = ["sequence", "time_us", "vsync", "zero_copy"];

    /// The fields of a frame's profile.
    const PROFILE: [&str; 5] = ["cpu", "run_us", "render_us", "cpu_khz", "gpu_mhz"];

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
            drawn_us: Some(65),
            presented: Some(Presented {
                sequence: 7,
                time_us: 70,
                vsync: true,
                zero_copy: false,
            }),
            missed: Some(false),
            planes: Some(vec![31]),
            rejected: Some(vec!["a scaled buffer".to_owned()]),
            profile: Some(Profile {
                cpu: Some(2),
                run_us: Some(3),
                render_us: 4,
                cpu_khz: Some(1_800_000),
                gpu_mhz: Some(900),
            }),
            pointer_alone_us: Some(vec![1_210]),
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
        let mut profile = PROFILE.to_vec();
        profile.sort_unstable();
        assert_eq!(keys(&written["profile"]), profile);
        let unshown = Record {
            target_sequence: None,
            target_us: None,
            deadline_us: None,
            gpu_us: None,
            submit_us: None,
            drawn_us: None,
            presented: None,
            missed: None,
            planes: None,
            rejected: None,
            profile: None,
            pointer_alone_us: None,
            ..shown()
        };
        let written: Value = atomos_json::from_str(&unshown.json()).expect("JSON");
        assert_eq!(keys(&written), expected);
        assert_eq!(written["presented"], Value::Null);
        assert_eq!(written["profile"], Value::Null);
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
            [target_us, deadline_us, gpu_us, submit_us, drawn_us] in any::<[Option<i64>; 5]>(),
            presented in option::of(any::<(u32, i64, bool, bool)>()),
            missed in option::of(any::<bool>()),
            planes in option::of(proptest::collection::vec(any::<u32>(), 0..4)),
            rejected in option::of(proptest::collection::vec(".{0,12}", 0..3)),
            profile in option::of(any::<(Option<u32>, Option<i64>, i64, Option<u32>, Option<u32>)>()),
            pointer_alone_us in option::of(proptest::collection::vec(any::<i64>(), 0..3)),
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
                drawn_us,
                presented: presented.map(|(sequence, time_us, vsync, zero_copy)| Presented {
                    sequence,
                    time_us,
                    vsync,
                    zero_copy,
                }),
                missed,
                planes,
                rejected,
                profile: profile.map(|(cpu, run_us, render_us, cpu_khz, gpu_mhz)| Profile {
                    cpu,
                    run_us,
                    render_us,
                    cpu_khz,
                    gpu_mhz,
                }),
                pointer_alone_us,
            };
            assert_eq!(read(&(record.json() + "\n")).expect("reads"), [record]);
        }
    }

    /// Verifies: decision 0352 (the records a field of a debug entry).
    /// Technique: equivalence -- an entry with the field as text, one with
    /// it as journalctl's bytes, one without it, a line that is no entry.
    /// Oracle: journalctl(1), `--output=json`: a value journalctl does not
    /// print is written as an array of its bytes.
    #[test]
    fn the_records_are_read_from_the_field_of_each_entry_journalctl_writes() {
        let line = |frame: u64| Record { frame, ..shown() }.json();
        let as_text = Value::from(format!("{}\n{}", line(1), line(2)));
        let as_bytes = Value::from(
            line(3)
                .bytes()
                .map(|byte| Value::from(u64::from(byte)))
                .collect::<Vec<_>>(),
        );
        let entry = |value: Option<Value>| {
            let mut entry = Map::new();
            entry.insert("MESSAGE".to_owned(), Value::from("frames' records"));
            if let Some(value) = value {
                entry.insert(FIELD.to_owned(), value);
            }
            Value::Object(entry).to_string()
        };
        let journal = [entry(Some(as_text)), entry(None), entry(Some(as_bytes))].join("\n");
        let frames: Vec<u64> = read_journal(&journal)
            .expect("the records")
            .iter()
            .map(|record| record.frame)
            .collect();
        assert_eq!(frames, [1, 2, 3]);
        assert!(matches!(
            read_journal("no entry"),
            Err(Error::Entry { line: 1, .. })
        ));
        assert!(matches!(
            read_journal(&entry(Some(Value::from(7)))),
            Err(Error::Unreadable { line: 1 })
        ));
    }
}
