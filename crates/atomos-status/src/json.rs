// SPDX-License-Identifier: Apache-2.0

//! The JSON form of a status, as `atomos status --json` writes it: the
//! result in the one envelope of every `--json` answer
//! (`atomos_output::envelope`), with no version member before 1.0
//! (D-20261223-0809). It says what the caller's tier sees: every item's
//! verdict, and its value only where the tier sees it; an item whose value
//! is above the tier says so, `"value_for": "root"`, so that a program
//! knows what it lacks rather than missing it silently.

use atomos_catalogue::status::Verdict;
use serde::Serialize;

use crate::item::{Dependents, Item, Tier};
use crate::reading::{Assessment, Cause, Unreadable};
use crate::status::{Agent, Status, Summary, Via};
use crate::text::identifier;
use crate::value::{Fact, Value};

/// The result `atomos status --json` answers with.
#[derive(Serialize)]
struct Answer<'a> {
    /// The machine that answered.
    machine: &'a str,
    /// The atomos version it runs.
    version: &'a str,
    /// From where it answered.
    via: ViaView<'a>,
    /// The caller's tier.
    tier: &'static str,
    /// When it was read (RFC 3339).
    read_at: String,
    /// Whether the agent answered, and since when it has not.
    agent: AgentView,
    /// What it comes to.
    summary: SummaryView,
    /// Every item, in the table's order.
    items: Vec<ItemView<'a>>,
}

/// From where the machine answered, as the JSON says it.
#[derive(Serialize)]
struct ViaView<'a> {
    /// `here` or `report`.
    answered: &'static str,
    /// The computer that received the report.
    #[serde(skip_serializing_if = "Option::is_none")]
    received_on: Option<&'a str>,
}

/// The agent, as the JSON says it.
#[derive(Serialize)]
struct AgentView {
    answered: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    silent_since: Option<String>,
}

/// The summary, as the JSON says it.
#[derive(Serialize)]
struct SummaryView {
    all_well: bool,
    exit_code: u8,
    faults: usize,
    warnings: usize,
    unknown: usize,
    unknown_for_the_agent: usize,
    notices: usize,
    absent: usize,
    withheld: usize,
}

/// One item, as the JSON says it to a tier.
#[derive(Serialize)]
struct ItemView<'a> {
    /// Its identifier; without its subject's name where the tier does not
    /// see its value.
    id: String,
    category: &'static str,
    title: &'static str,
    /// Its verdict's word: null for what the machine cannot know.
    verdict: Option<&'static str>,
    /// The tier its value is for, where the caller's is below it.
    #[serde(skip_serializing_if = "Option::is_none")]
    value_for: Option<&'static str>,
    /// What it says, where the tier sees it.
    #[serde(skip_serializing_if = "Option::is_none")]
    facts: Option<Vec<FactView>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    read_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    as_of: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    unknown: Option<UnknownView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    absent: Option<AbsentView<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    remedy: Option<&'static str>,
    /// The command the remedy names to run, apart from its text: a line to
    /// copy (decision 0028, 2026-12-28).
    #[serde(skip_serializing_if = "Option::is_none")]
    remedy_command: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    entry: Option<&'static str>,
    /// Its details the tier sees, where it sees the item.
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<Vec<FactView>>,
    /// How many of its details are for a tier above the caller's, where
    /// the caller sees the item: of one they do not, not even that.
    #[serde(skip_serializing_if = "Option::is_none")]
    details_withheld: Option<usize>,
    /// What stops when it fails, for root.
    #[serde(skip_serializing_if = "Option::is_none")]
    dependents: Option<Vec<String>>,
    /// How many things stop when it fails, for a caller below root who sees
    /// the item.
    #[serde(skip_serializing_if = "Option::is_none")]
    dependents_withheld: Option<usize>,
}

/// Why an item is unknown, as the JSON says it.
#[derive(Serialize)]
struct UnknownView {
    /// `unreadable`, `agent`, `stale`, `ahead`, `expired` or `undated`.
    cause: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    why: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    at: Option<String>,
}

/// What the machine cannot know, as the JSON says it.
#[derive(Serialize)]
struct AbsentView<'a> {
    because: &'static str,
    look: &'a str,
}

/// One fact, as the JSON says it: its value in the base unit it names.
#[derive(Serialize)]
struct FactView {
    term: &'static str,
    value: atomos_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    unit: Option<&'static str>,
}

impl FactView {
    fn of(fact: &Fact) -> Self {
        let (value, unit) = match &fact.value {
            Value::Count(count) => (atomos_json::Value::from(*count), None),
            Value::Bytes(bytes) => (atomos_json::Value::from(*bytes), Some("bytes")),
            Value::BytesPerSecond(rate) => {
                (atomos_json::Value::from(*rate), Some("bytes_per_second"))
            }
            Value::Ratio { part, whole } => (
                atomos_json::json!({"part": part, "whole": whole}),
                Some("ratio"),
            ),
            Value::Duration(span) => (
                atomos_json::Value::from(span.as_secs_f64()),
                Some("seconds"),
            ),
            Value::Moment(moment) => (atomos_json::Value::from(moment.to_string()), None),
            Value::Word(word) => (atomos_json::Value::from(*word), None),
            Value::Name(name) => (atomos_json::Value::from(name.as_str()), None),
            Value::Finding(kind) => (atomos_json::Value::from(kind.word()), Some("finding")),
        };
        Self {
            term: fact.term,
            value,
            unit,
        }
    }
}

impl<'a> ItemView<'a> {
    fn of(item: &'a Item, tier: Tier) -> Self {
        let seen = item.seen_by(tier);
        let mut view = Self {
            id: identifier(item.id(), tier),
            category: item.category().word(),
            title: item.id().spec().title,
            verdict: item.verdict().map(Verdict::word),
            value_for: (!seen).then(|| item.tier().word()),
            facts: None,
            read_at: None,
            as_of: None,
            unknown: None,
            absent: None,
            remedy: None,
            remedy_command: None,
            entry: item.judged().entry().map(|entry| entry.id),
            details: None,
            details_withheld: None,
            dependents: None,
            dependents_withheld: None,
        };
        if let Some((details, withheld)) = item.details_for(tier) {
            view.details = Some(
                details
                    .iter()
                    .map(|detail| FactView::of(&detail.fact))
                    .collect(),
            );
            view.details_withheld = Some(withheld);
        }
        match item.dependents_for(tier) {
            Some(Dependents::Named(named)) => {
                view.dependents = Some(
                    named
                        .iter()
                        .map(|dependent| identifier(dependent, tier))
                        .collect(),
                );
            }
            Some(Dependents::Counted(count)) => view.dependents_withheld = Some(count),
            None => {}
        }
        if !seen {
            return view;
        }
        let remedy = item.judged().remedy();
        view.remedy = remedy.map(|action| action.text);
        view.remedy_command = remedy.and_then(|action| action.run);
        match item.judged().assessment() {
            Assessment::Judged {
                facts, at, as_of, ..
            } => {
                view.facts = Some(facts.iter().map(FactView::of).collect());
                view.read_at = Some(at.to_string());
                view.as_of = as_of.map(|as_of| as_of.to_string());
            }
            Assessment::Unknown(cause) => view.unknown = Some(UnknownView::of(cause)),
            Assessment::Absent(absence) => {
                view.absent = Some(AbsentView {
                    because: absence.because,
                    look: &absence.look,
                });
            }
        }
        view
    }
}

impl UnknownView {
    fn of(cause: &Cause) -> Self {
        let (cause, why, at) = match cause {
            Cause::Unreadable(Unreadable::Source { why }) => {
                ("unreadable", Some(why.clone()), None)
            }
            Cause::Unreadable(Unreadable::Agent) => ("agent", None, None),
            Cause::Stale { at } => ("stale", None, Some(at)),
            Cause::Expired { as_of } => ("expired", None, Some(as_of)),
            Cause::Undated => ("undated", None, None),
            Cause::Ahead { at } => ("ahead", None, Some(at)),
        };
        Self {
            cause,
            why,
            at: at.map(ToString::to_string),
        }
    }
}

/// The status as `atomos status --json` writes it, in the one envelope.
///
/// # Errors
///
/// [`atomos_json::Error`] where the answer cannot be written: said, never an
/// empty document (§6a).
pub fn json(status: &Status) -> Result<String, atomos_json::Error> {
    let summary = Summary::of(status);
    let answer = Answer {
        machine: &status.machine,
        version: &status.version,
        via: match &status.via {
            Via::Here => ViaView {
                answered: "here",
                received_on: None,
            },
            Via::Report { on } => ViaView {
                answered: "report",
                received_on: Some(on),
            },
        },
        tier: status.tier.word(),
        read_at: status.at.to_string(),
        agent: AgentView {
            answered: status.agent == Agent::Answered,
            silent_since: match status.agent {
                Agent::Silent { since } => since.map(|since| since.to_string()),
                Agent::Answered => None,
            },
        },
        summary: SummaryView {
            all_well: summary.all_well(),
            exit_code: summary.exit_code(),
            faults: summary.faults,
            warnings: summary.warnings,
            unknown: summary.unknown,
            unknown_for_the_agent: summary.unknown_for_the_agent,
            notices: summary.notices,
            absent: summary.absent,
            withheld: summary.withheld,
        },
        items: status
            .items
            .iter()
            .map(|item| ItemView::of(item, status.tier))
            .collect(),
    };
    atomos_output::envelope::written(&answer, &[])
}
