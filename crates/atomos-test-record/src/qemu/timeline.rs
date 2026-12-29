// SPDX-License-Identifier: Apache-2.0

//! A run's timeline read back: the file `atomos` writes where
//! `ATOMOS_TIMINGS` names one (`atomos_output`'s timeline; the manual's
//! "How atomos speaks", "The timeline"), in the Trace Event Format's JSON Array Format, its closing
//! bracket left off. What the bench takes of it is every complete event:
//! each step of each route, each route whole, and each span.
//!
//! An empty file is a command that timed nothing; a program that writes
//! none at all -- an `atomos` from before its timeline -- is a run with no
//! phases, which the bench says, and its whole times are still compared.
//!
//! The whole of a timeline ([`read_whole`]) holds besides its counter events
//! ([`Counted`]) -- each a series' numbers at a moment, as a QEMU test's
//! record says the load it met -- and its metadata events but the tracks'
//! names ([`Described`]), as the record says where its test ran and each
//! console it keeps (`atomos_testkit::evidence`).
//!
//! A time read back is judged no finer than a history keeps it, a
//! [`TENTH`] of a second, and never below the [`SHORTEST`] time; and
//! where a machine has too few runs to say its own spread, it is taken as
//! [`UNSAID_SPREAD`]: the bounds the CI's time judge holds a test's time
//! to, and the comparison of a run's records with the landed run's holds
//! each part of them to, one definition for both.

use std::collections::BTreeMap;

use serde::Deserialize;

/// The tenth of a second a history writes a time in (the CI's driver's
/// history of runs, a row a line): what is kept of a run is measured no
/// finer.
pub const TENTH: f64 = 0.1;

/// The least time judged: half the [`TENTH`] a history writes a time in,
/// for one written as nought.
pub const SHORTEST: f64 = TENTH / 2.0;

/// The spread where a machine has too few runs to say its own: about a
/// tenth.
pub const UNSAID_SPREAD: f64 = 0.1;

/// One step, route or span of a run, as its timeline says it.
#[derive(Debug, Clone, PartialEq)]
pub struct Timed {
    /// The route it is a step of, or the route itself; the span's target.
    pub route: String,
    /// What it is called.
    pub name: String,
    /// Its phase: `fetch`, `step`, `pack`, `route` for a route whole, `span`
    /// for a span.
    pub phase: String,
    /// The module that does it, for a step of a build's plan.
    pub module: Option<String>,
    /// How it ended: `ran`, `cached` or `failed`; nothing for a route or a
    /// span.
    pub outcome: Option<String>,
    /// When it began, in seconds since the command began.
    pub began: f64,
    /// How long it took, in seconds.
    pub took: f64,
}

/// A counter event: the numbers of a series at a moment.
#[derive(Debug, Clone, PartialEq)]
pub struct Counted {
    /// The series.
    pub name: String,
    /// When, in seconds since the command began.
    pub at: f64,
    /// Each number by its name, in the order of their names.
    pub values: Vec<(String, f64)>,
}

/// A metadata event that is no track's name: a fact of the timeline whole.
#[derive(Debug, Clone, PartialEq)]
pub struct Described {
    /// What it says.
    pub name: String,
    /// Each value by its name, in the order of their names.
    pub values: Vec<(String, Fact)>,
}

impl Described {
    /// The text it says by `key`, where it says one.
    #[must_use]
    pub fn text(&self, key: &str) -> Option<&str> {
        self.values.iter().find_map(|(named, value)| match value {
            Fact::Text(text) if named == key => Some(text.as_str()),
            _ => None,
        })
    }

    /// The whole number it says by `key`, where it says one.
    #[must_use]
    pub fn count(&self, key: &str) -> Option<u64> {
        self.values.iter().find_map(|(named, value)| match value {
            Fact::Count(count) if named == key => Some(*count),
            _ => None,
        })
    }
}

/// A value a metadata event says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fact {
    /// A text.
    Text(String),
    /// A whole number.
    Count(u64),
}

/// A timeline whole: its complete events, its counter events and its
/// metadata events but the tracks' names, each in the order written.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Whole {
    /// Its complete events.
    pub timed: Vec<Timed>,
    /// Its counter events.
    pub counted: Vec<Counted>,
    /// Its metadata events but the tracks' names.
    pub described: Vec<Described>,
    /// Each value of a counter or metadata event left out, said: one that
    /// is no number of nought or more, or neither a text nor a whole
    /// number.
    pub unread: Vec<String>,
}

/// The metadata event that names a track.
const TRACK_NAMED: &str = "thread_name";

/// An event of the format, as far as the bench reads one.
#[derive(Debug, Deserialize)]
struct Event {
    name: String,
    #[serde(default)]
    cat: String,
    ph: String,
    #[serde(default)]
    ts: f64,
    #[serde(default)]
    dur: f64,
    #[serde(default)]
    args: Args,
}

/// An event's arguments, as far as the bench reads them.
#[derive(Debug, Default, Deserialize)]
struct Args {
    route: Option<String>,
    target: Option<String>,
    module: Option<String>,
    outcome: Option<String>,
    /// Every other argument: a counter's numbers, a fact's values.
    #[serde(flatten)]
    other: BTreeMap<String, atomos_json::Value>,
}

/// Why a timeline does not read.
#[derive(Debug, thiserror::Error)]
pub enum Unread {
    /// It is no JSON array of trace events: said by where and by what
    /// kind of fault, never by what it held (CONTRIBUTING.md, section 6).
    #[error("the timeline is no array of trace events: {why}, at line {line}, column {column}")]
    Json {
        /// The kind of fault, in words that name nothing read
        /// (`atomos_json::Error::fault`).
        why: &'static str,
        /// The line it was found on, from one.
        line: usize,
        /// The column, from one.
        column: usize,
    },
    /// An event began before the command, or took less than nothing.
    #[error(
        "the event {name:?} begins at {ts} and lasts {dur} microseconds: neither is below nought"
    )]
    Negative {
        /// The event.
        name: String,
        /// Its start.
        ts: f64,
        /// Its duration.
        dur: f64,
    },
}

/// The complete events of a timeline's `text`, in the order they ended.
///
/// # Errors
///
/// The text is no JSON array of trace events, closed or not, or an event
/// begins before the command or lasts less than nothing.
pub fn read(text: &str) -> Result<Vec<Timed>, Unread> {
    read_whole(text).map(|whole| whole.timed)
}

/// The timeline whole of `text`: [`read`]'s complete events, and its counter
/// and metadata events -- a counter's value that is no number of nought or
/// more, and a fact's that is neither a text nor a whole number, left out
/// and said in [`Whole::unread`].
///
/// # Errors
///
/// As [`read`].
pub fn read_whole(text: &str) -> Result<Whole, Unread> {
    let text = text.trim_end();
    if text.is_empty() {
        return Ok(Whole::default());
    }
    let closed = if text.ends_with(']') {
        text.to_owned()
    } else {
        format!("{text}\n]")
    };
    let events: Vec<Event> = atomos_json::from_str(&closed).map_err(|source| Unread::Json {
        why: source.fault(),
        line: source.line(),
        column: source.column(),
    })?;
    if let Some(event) = events
        .iter()
        .find(|event| event.ts < 0.0 || event.dur < 0.0)
    {
        return Err(Unread::Negative {
            name: event.name.clone(),
            ts: event.ts,
            dur: event.dur,
        });
    }
    let mut whole = Whole::default();
    for event in events {
        match event.ph.as_str() {
            "X" => whole.timed.push(Timed {
                route: event
                    .args
                    .route
                    .or(event.args.target)
                    .unwrap_or_else(|| event.name.clone()),
                name: event.name,
                phase: event.cat,
                module: event.args.module,
                outcome: event.args.outcome,
                began: event.ts / 1e6,
                took: event.dur / 1e6,
            }),
            "C" => {
                let mut values = Vec::new();
                for (key, value) in &event.args.other {
                    match value.as_f64().filter(|number| *number >= 0.0) {
                        Some(number) => values.push((key.clone(), number)),
                        None => whole.unread.push(left_out(&event.name, key)),
                    }
                }
                whole.counted.push(Counted {
                    name: event.name,
                    at: event.ts / 1e6,
                    values,
                });
            }
            "M" if event.name != TRACK_NAMED => {
                let mut values = Vec::new();
                for (key, value) in &event.args.other {
                    let fact = match value {
                        atomos_json::Value::String(text) => Some(Fact::Text(text.clone())),
                        other => other.as_u64().map(Fact::Count),
                    };
                    match fact {
                        Some(fact) => values.push((key.clone(), fact)),
                        None => whole.unread.push(left_out(&event.name, key)),
                    }
                }
                whole.described.push(Described {
                    name: event.name,
                    values,
                });
            }
            _ => {}
        }
    }
    Ok(whole)
}

/// The value `key` of the event `name` left out, said.
fn left_out(name: &str, key: &str) -> String {
    format!("the event {name:?} holds {key:?}, which is no value of its kind: left out")
}

/// What a run's timeline sums to by phase: each phase's time over every
/// route, in the order the phases first came -- the routes themselves left
/// out, which hold the rest.
#[must_use]
pub fn by_phase(timed: &[Timed]) -> Vec<(String, f64)> {
    let mut phases: Vec<(String, f64)> = Vec::new();
    for event in timed.iter().filter(|event| event.phase != "route") {
        let phase = if event.phase == "span" {
            // A span is its name's phase -- `resolve` -- and lies inside a
            // step, whose time holds it too.
            event.name.as_str()
        } else {
            event.phase.as_str()
        };
        match phases.iter_mut().find(|(known, _)| known == phase) {
            Some((_, sum)) => *sum += event.took,
            None => phases.push((phase.to_owned(), event.took)),
        }
    }
    phases
}

#[cfg(test)]
mod tests {
    //! The timeline read as `atomos` writes it.

    use super::{by_phase, read};

    /// A timeline as `atomos_output` writes one: opened, a comma before
    /// every event but the first, not closed.
    const WRITTEN: &str = r#"[
{"args":{"name":"Build gw01"},"name":"thread_name","ph":"M","pid":7,"tid":1},
{"args":{"outcome":"ran","route":"Build gw01"},"cat":"fetch","dur":1200000,"name":"Read package indexes","ph":"X","pid":7,"tid":1,"ts":500},
{"args":{"target":"atomos_engine::run"},"cat":"span","dur":250000,"name":"resolve","ph":"X","pid":7,"tid":4294967296,"ts":1300000},
{"args":{"module":"zfs","outcome":"cached","route":"Build gw01"},"cat":"step","dur":2000000,"name":"Build OpenZFS","ph":"X","pid":7,"tid":1,"ts":1200500},
{"args":{"module":"apt","outcome":"ran","route":"Build gw01"},"cat":"step","dur":500000,"name":"Install packages: chrony","ph":"X","pid":7,"tid":1,"ts":3200500},
{"cat":"route","dur":4000000,"name":"Build gw01","ph":"X","pid":7,"tid":1,"ts":0}"#;

    #[test]
    fn a_timeline_reads_open_or_closed_and_empty_is_none() {
        // Technique: example. Oracle: the Trace Event Format's JSON Array
        // Format, whose closing bracket is optional.
        let open = read(WRITTEN).expect("read");
        let closed = read(&format!("{WRITTEN}\n]\n")).expect("read");
        assert_eq!(open, closed);
        assert_eq!(open.len(), 5, "the metadata event is no complete event");
        assert_eq!(open[0].route, "Build gw01");
        assert_eq!(open[0].phase, "fetch");
        assert!((open[0].took - 1.2).abs() < 1e-9 && (open[0].began - 0.0005).abs() < 1e-9);
        assert_eq!(open[1].route, "atomos_engine::run");
        assert_eq!(open[2].module.as_deref(), Some("zfs"));
        assert_eq!(open[2].outcome.as_deref(), Some("cached"));
        assert_eq!(open[4].route, "Build gw01", "a route is its own");
        assert_eq!(read("").expect("empty"), Vec::new());
        // A value of the wrong kind is said by its place, never by itself
        // (CONTRIBUTING §6).
        let unread = read("[\n{\"name\": \"hunter2\", \"ph\": 1}").expect_err("no event");
        assert!(matches!(unread, super::Unread::Json { .. }));
        let said = atomos_error::said(&unread);
        assert!(
            said.contains("line 2") && !said.contains("hunter2"),
            "{said}"
        );
        assert!(matches!(
            read(r#"[{"name":"x","ph":"X","ts":5,"dur":-1}]"#),
            Err(super::Unread::Negative { .. })
        ));
        assert!(matches!(
            read(r#"[{"name":"x","ph":"X","ts":-5,"dur":1}"#),
            Err(super::Unread::Negative { .. })
        ));
    }

    /// Verifies: REQ-CI-6105. Technique: partition. Oracle: specification,
    /// the Trace Event Format's counter and metadata events.
    #[test]
    fn a_timeline_whole_holds_its_counters_and_its_facts_beside_its_events() {
        // Partition: a counter of numbers, one of none, a fact of a text and
        // a number, a track's name (no fact), and each value of the wrong
        // kind left out and said by its event and its name, the rest of its
        // event kept.
        let text = format!(
            "{WRITTEN},\n\
             {{\"args\":{{\"processors\":7,\"disks\":0}},\"name\":\"waited\",\"ph\":\"C\",\"pid\":7,\"ts\":2500000}},\n\
             {{\"args\":{{}},\"name\":\"none\",\"ph\":\"C\",\"pid\":7,\"ts\":0}},\n\
             {{\"args\":{{\"host\":\"build21\",\"processors\":64}},\"name\":\"record\",\"ph\":\"M\",\"pid\":7}}"
        );
        let whole = super::read_whole(&text).expect("read");
        assert_eq!(whole.timed, read(WRITTEN).expect("read"));
        assert_eq!(
            whole.counted,
            [
                super::Counted {
                    name: "waited".to_owned(),
                    at: 2.5,
                    values: vec![("disks".to_owned(), 0.0), ("processors".to_owned(), 7.0)],
                },
                super::Counted {
                    name: "none".to_owned(),
                    at: 0.0,
                    values: Vec::new(),
                },
            ]
        );
        assert_eq!(whole.described.len(), 1, "a track's name is no fact");
        let record = &whole.described[0];
        assert_eq!(record.name, "record");
        assert_eq!(record.text("host"), Some("build21"));
        assert_eq!(record.count("processors"), Some(64));
        assert_eq!(record.text("processors"), None);
        assert_eq!(record.count("host"), None);
        assert_eq!(record.text("workspace"), None);
        assert!(whole.unread.is_empty(), "{:?}", whole.unread);
        for (left, name) in [
            (
                r#"[{"args":{"cpu":"many","io":1},"name":"waited","ph":"C","ts":0}]"#,
                "waited",
            ),
            (
                r#"[{"args":{"cpu":-1,"io":1},"name":"waited","ph":"C","ts":0}]"#,
                "waited",
            ),
            (
                r#"[{"args":{"cpu":1.5,"io":1},"name":"record","ph":"M"}]"#,
                "record",
            ),
            (
                r#"[{"args":{"cpu":[1],"io":1},"name":"record","ph":"M"}]"#,
                "record",
            ),
        ] {
            let whole = super::read_whole(left).expect("read, the value left out");
            assert_eq!(
                whole.unread,
                [format!(
                    "the event {name:?} holds \"cpu\", which is no value of its kind: left out"
                )],
                "{left}"
            );
            let kept: Vec<&str> = whole
                .counted
                .iter()
                .flat_map(|counted| counted.values.iter().map(|(key, _)| key.as_str()))
                .chain(
                    whole
                        .described
                        .iter()
                        .flat_map(|fact| fact.values.iter().map(|(key, _)| key.as_str())),
                )
                .collect();
            assert_eq!(kept, ["io"], "{left}");
            assert_eq!(read(left).expect("read").len(), 0);
        }
        assert_eq!(
            super::read_whole("").expect("empty"),
            super::Whole::default()
        );
    }

    #[test]
    fn phases_sum_over_steps_and_spans_by_their_names() {
        // Technique: example. Oracle: the sum of the events' durations by
        // phase, a route whole left out and a span by its name.
        let phases = by_phase(&read(WRITTEN).expect("read"));
        let get = |name: &str| {
            phases
                .iter()
                .find(|(phase, _)| phase == name)
                .map(|(_, sum)| *sum)
        };
        assert_eq!(
            phases
                .iter()
                .map(|(phase, _)| phase.as_str())
                .collect::<Vec<_>>(),
            ["fetch", "resolve", "step"]
        );
        assert!((get("step").expect("steps") - 2.5).abs() < 1e-9);
        assert!((get("resolve").expect("span") - 0.25).abs() < 1e-9);
        assert_eq!(get("route"), None);
    }
}
