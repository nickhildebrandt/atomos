// SPDX-License-Identifier: Apache-2.0

//! The JSON form of a status, as `atomos status --json` writes it: the
//! result in the one envelope of every `--json` answer
//! (`atomos_output::envelope`), with no version member before 1.0
//! (D-20261223-0809). It says what the caller's tier sees: every item's
//! verdict, and its value only where the tier sees it; an item whose value
//! is above the tier says so, `"value_for": "root"`, so that a program
//! knows what it lacks rather than missing it silently.
//!
//! The result is one format wherever a status is said (Q-473): the agent's
//! answer on the status socket is it, and the attested report's body is
//! root's ([`crate::wire`]). Its types are written once, here, and read
//! back by the same types: every member a caller does not know refuses the
//! answer rather than being passed over.
//!
//! A fact's value is written in the base unit its kind names, exactly: a
//! share as its part and its whole, a span of time as whole seconds and
//! nanoseconds, a moment in RFC 3339 -- so that what is read back is what
//! was written.

use atomos_catalogue::status::Verdict;
use serde::{Deserialize, Serialize};

use crate::item::{Dependents, Item, Tier};
use crate::reading::{Assessment, Cause, Unreadable};
use crate::status::{Agent, Status, Summary, Via};
use crate::text::identifier;
use crate::value::{Fact, Value};

/// The result `atomos status --json` answers with.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Answer {
    /// The machine that answered.
    pub(crate) machine: String,
    /// The atomos version it runs.
    pub(crate) version: String,
    /// From where it answered.
    pub(crate) via: ViaView,
    /// The caller's tier.
    pub(crate) tier: String,
    /// When it was read (RFC 3339).
    pub(crate) read_at: String,
    /// Whether the agent answered, and since when it has not.
    pub(crate) agent: AgentView,
    /// What it comes to.
    pub(crate) summary: SummaryView,
    /// Every item, in the table's order.
    pub(crate) items: Vec<ItemView>,
}

/// From where the machine answered, as the JSON says it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ViaView {
    /// `here` or `report`.
    pub(crate) answered: String,
    /// The computer that received the report.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) received_on: Option<String>,
}

/// The agent, as the JSON says it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AgentView {
    pub(crate) answered: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) silent_since: Option<String>,
}

/// The summary, as the JSON says it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SummaryView {
    pub(crate) all_well: bool,
    pub(crate) exit_code: u8,
    pub(crate) faults: usize,
    pub(crate) warnings: usize,
    pub(crate) unknown: usize,
    pub(crate) unknown_for_the_agent: usize,
    pub(crate) notices: usize,
    pub(crate) absent: usize,
    pub(crate) withheld: usize,
}

impl SummaryView {
    /// A summary as the JSON says it.
    pub(crate) fn of(summary: Summary) -> Self {
        Self {
            all_well: summary.all_well(),
            exit_code: summary.exit_code(),
            faults: summary.faults,
            warnings: summary.warnings,
            unknown: summary.unknown,
            unknown_for_the_agent: summary.unknown_for_the_agent,
            notices: summary.notices,
            absent: summary.absent,
            withheld: summary.withheld,
        }
    }
}

/// One item, as the JSON says it to a tier.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ItemView {
    /// Its identifier; without its subject's name where the tier does not
    /// see its value.
    pub(crate) id: String,
    pub(crate) category: String,
    pub(crate) title: String,
    /// Its verdict's word: null for what the machine cannot know.
    pub(crate) verdict: Option<String>,
    /// The tier its value is for, where the caller's is below it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) value_for: Option<String>,
    /// What it says, where the tier sees it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) facts: Option<Vec<FactView>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) read_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) as_of: Option<String>,
    /// The source's word for the state it was read in, where its check
    /// judges states and the tier sees it: what its text of what to do is
    /// chosen by.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) unknown: Option<UnknownView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) absent: Option<AbsentView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) remedy: Option<String>,
    /// The command the remedy names to run, apart from its text: a line to
    /// copy (decision 0028, 2026-12-28).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) remedy_command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) entry: Option<String>,
    /// Its details the tier sees, where it sees the item.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) details: Option<Vec<FactView>>,
    /// How many of its details are for a tier above the caller's, where
    /// the caller sees the item: of one they do not, not even that.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) details_withheld: Option<usize>,
    /// What stops when it fails, for root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) dependents: Option<Vec<String>>,
    /// How many things stop when it fails, for a caller below root who sees
    /// the item.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) dependents_withheld: Option<usize>,
}

/// Why an item is unknown, as the JSON says it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UnknownView {
    /// `unreadable`, `agent`, `stale`, `ahead`, `expired` or `undated`.
    pub(crate) cause: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) why: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) at: Option<String>,
}

/// What the machine cannot know, as the JSON says it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AbsentView {
    pub(crate) because: String,
    pub(crate) look: String,
}

/// One fact, as the JSON says it: its term, the kind of its value -- the
/// base unit it is in, where it has one -- and the value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FactView {
    pub(crate) term: String,
    /// `count`, `bytes`, `bytes_per_second`, `ratio`, `duration`,
    /// `moment`, `word`, `name` or `finding`.
    pub(crate) kind: String,
    pub(crate) value: atomos_json::Value,
}

impl FactView {
    fn of(fact: &Fact) -> Self {
        let (kind, value) = match &fact.value {
            Value::Count(count) => ("count", atomos_json::Value::from(*count)),
            Value::Bytes(bytes) => ("bytes", atomos_json::Value::from(*bytes)),
            Value::BytesPerSecond(rate) => ("bytes_per_second", atomos_json::Value::from(*rate)),
            Value::Ratio { part, whole } => {
                ("ratio", atomos_json::json!({"part": part, "whole": whole}))
            }
            Value::Duration(span) => (
                "duration",
                atomos_json::json!({"seconds": span.as_secs(), "nanoseconds": span.subsec_nanos()}),
            ),
            Value::Moment(moment) => ("moment", atomos_json::Value::from(moment.to_string())),
            Value::Word(word) => ("word", atomos_json::Value::from(word.as_ref())),
            Value::Name(name) => ("name", atomos_json::Value::from(name.as_str())),
            Value::Finding(kind) => ("finding", atomos_json::Value::from(kind.word())),
        };
        Self {
            term: fact.term.to_string(),
            kind: kind.to_owned(),
            value,
        }
    }
}

impl ItemView {
    /// An item as a tier is told it.
    pub(crate) fn of(item: &Item, tier: Tier) -> Self {
        let seen = item.seen_by(tier);
        let mut view = Self {
            id: identifier(item.id(), tier),
            category: item.category().word().to_owned(),
            title: item.id().spec().title.to_owned(),
            verdict: item.verdict().map(|verdict| verdict.word().to_owned()),
            value_for: (!seen).then(|| item.tier().word().to_owned()),
            facts: None,
            read_at: None,
            as_of: None,
            state: None,
            unknown: None,
            absent: None,
            remedy: None,
            remedy_command: None,
            entry: item.judged().entry().map(|entry| entry.id.to_owned()),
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
            // That the agent's absence is why it is unknown is no value of
            // the item's: every tier is told it, as the summary counts it.
            if let Assessment::Unknown(Cause::Unreadable(Unreadable::Agent)) =
                item.judged().assessment()
            {
                view.unknown = Some(UnknownView::of(&Cause::Unreadable(Unreadable::Agent)));
            }
            return view;
        }
        let remedy = item.judged().remedy();
        view.remedy = remedy.map(|action| action.text.to_owned());
        view.remedy_command = remedy.and_then(|action| action.run).map(str::to_owned);
        view.state = item.judged().state().map(str::to_owned);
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
                    because: absence.because.to_string(),
                    look: absence.look.clone(),
                });
            }
            // Only its verdict was told: there is nothing more to say.
            Assessment::Withheld(_) => {}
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
            cause: cause.to_owned(),
            why,
            at: at.map(ToString::to_string),
        }
    }
}

impl Answer {
    /// The result a status is said with, to its tier.
    pub(crate) fn of(status: &Status) -> Self {
        let (answered, received_on) = match &status.via {
            Via::Here => ("here", None),
            Via::Report { on } => ("report", Some(on.clone())),
        };
        Self {
            machine: status.machine.clone(),
            version: status.version.clone(),
            via: ViaView {
                answered: answered.to_owned(),
                received_on,
            },
            tier: status.tier.word().to_owned(),
            read_at: status.at.to_string(),
            agent: AgentView {
                answered: status.agent == Agent::Answered,
                silent_since: match status.agent {
                    Agent::Silent { since } => since.map(|since| since.to_string()),
                    Agent::Answered => None,
                },
            },
            summary: SummaryView::of(Summary::of(status)),
            items: status
                .items
                .iter()
                .map(|item| ItemView::of(item, status.tier))
                .collect(),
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
    atomos_output::envelope::written(&Answer::of(status), &[])
}

/// A verdict's word: the verdict, where it is one.
pub(crate) fn verdict(word: &str) -> Option<Verdict> {
    Verdict::ALL
        .into_iter()
        .find(|verdict| verdict.word() == word)
}
