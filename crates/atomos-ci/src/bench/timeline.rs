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

use serde::Deserialize;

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
    /// How it ended: `ran`, `cached`, `unanswered` or `failed`; nothing for
    /// a route or a span.
    pub outcome: Option<String>,
    /// When it began, in seconds since the command began.
    pub began: f64,
    /// How long it took, in seconds.
    pub took: f64,
}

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
}

atomos_error::error! {
    /// Why a timeline does not read.
    #[derive(Debug)]
    pub enum Unread {
        /// It is no JSON array of trace events.
        #[error("the timeline is no array of trace events")]
        Json(#[source] crate::json::Unparsed),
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
}

/// The complete events of a timeline's `text`, in the order they ended.
///
/// # Errors
///
/// The text is no JSON array of trace events, closed or not, or an event
/// begins before the command or lasts less than nothing.
pub fn read(text: &str) -> Result<Vec<Timed>, Unread> {
    let text = text.trim_end();
    if text.is_empty() {
        return Ok(Vec::new());
    }
    let closed = if text.ends_with(']') {
        text.to_owned()
    } else {
        format!("{text}\n]")
    };
    let events: Vec<Event> = atomos_json::from_str(&closed)
        .map_err(|source| Unread::Json(crate::json::Unparsed::of(&source)))?;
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
    Ok(events
        .into_iter()
        .filter(|event| event.ph == "X")
        .map(|event| Timed {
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
        })
        .collect())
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
        assert!(matches!(unread, super::Unread::Json(_)));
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
