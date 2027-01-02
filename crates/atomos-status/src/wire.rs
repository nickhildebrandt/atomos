// SPDX-License-Identifier: Apache-2.0

//! A status on the wire: what the agent, `atomos-node`, answers a caller on
//! its socket `de.ts13.atomos.Status` (decision 0302), and how the caller
//! reads it back into the model its pages are rendered from.
//!
//! The wire form is the result of `atomos status --json` ([`crate::json`]),
//! one format (Q-473): the agent writes the view of the caller's tier
//! ([`view`]) -- every verdict, and a value only where the tier sees it --
//! so that a value above a caller's tier never leaves the agent for that
//! caller; the attested report's body is root's view. A caller reads it
//! back with [`read`], which takes nothing on trust: every word names one
//! thing, every item a row of the table at the tier the view says, every
//! verdict agrees with what is said of its item, and the summary with the
//! items. What [`read`] gives says again, written, exactly what it read:
//! `view(&read(view(status)))` is `view(status)`.

use std::borrow::Cow;
use std::time::Duration;

use atomos_catalogue::Entry;
use atomos_catalogue::status::Verdict;
use jiff::Timestamp;

use crate::item::{Item, Tier, Told};
use crate::json::{Answer, FactView, ItemView, SummaryView, UnknownView, verdict};
use crate::reading::{Absence, Assessment, Cause, Judged, Unreadable};
use crate::status::{Agent, Status, Summary, Via};
use crate::table::{ItemId, Unnamed};
use crate::value::{Detail, Fact, Value};

/// The view of `status` its tier reads, as the agent answers it: the
/// result of `atomos status --json`.
///
/// # Errors
///
/// [`atomos_json::Error`] where it cannot be written.
pub fn view(status: &Status) -> Result<atomos_json::Value, atomos_json::Error> {
    atomos_json::to_value(Answer::of(status))
}

atomos_error::error! {
    /// Why a view could not be read back.
    #[derive(Debug)]
    pub enum Unread {
        /// It is not a view's shape: a member missing, unknown or of another
        /// type.
        #[error("it is not a status's shape")]
        Shape(#[source] atomos_json::Error),
        /// A word names nothing of its kind: a tier, a verdict, a cause, a
        /// fact's kind, a way the machine answered.
        #[error("{word:?} names no {what}")]
        Word {
            /// What the word is to name.
            what: &'static str,
            /// The word.
            word: String,
        },
        /// A moment is not one as a view writes it.
        #[error("{0:?} is no moment as a view writes one, RFC 3339 in UTC")]
        Moment(String),
        /// An identifier names no item.
        #[error("{0}")]
        Item(Unnamed),
        /// An entry the catalogue does not hold.
        #[error("{0:?} is no entry of the catalogue")]
        Entry(String),
        /// What it says of an item contradicts itself, its row or its tier.
        #[error("what it says of {:?} cannot be: {}", .0.item, .0.why)]
        Contradicted(Contradiction),
        /// Its summary is not what its items come to.
        #[error("its summary is not what its items come to")]
        Summary,
    }
}

/// What a view says of one item that cannot be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contradiction {
    /// The item, by the identifier the view gave it.
    pub item: String,
    /// What cannot be.
    pub why: &'static str,
}

/// `view` read back into the status it says, each item's entry found by
/// `entries` -- the runtime catalogue's `entry` on a machine.
///
/// # Errors
///
/// [`Unread`], naming the first thing that cannot be read or cannot be.
pub fn read(
    view: atomos_json::Value,
    entries: fn(&str) -> Option<&'static Entry>,
) -> Result<Status, Unread> {
    let answer: Answer = atomos_json::from_value(view).map_err(Unread::Shape)?;
    let tier = tier(&answer.tier)?;
    let via = match (answer.via.answered.as_str(), answer.via.received_on) {
        ("here", None) => Via::Here,
        ("report", Some(on)) => Via::Report { on },
        (word, _) => {
            return Err(Unread::Word {
                what: "way a machine answered, with its receiver where it has one",
                word: word.to_owned(),
            });
        }
    };
    let agent = match (answer.agent.answered, answer.agent.silent_since) {
        (true, None) => Agent::Answered,
        (true, Some(since)) => return Err(Unread::Moment(since)),
        (false, since) => Agent::Silent {
            since: since.as_deref().map(moment).transpose()?,
        },
    };
    let items = answer
        .items
        .into_iter()
        .map(|view| item(&view, tier, entries))
        .collect::<Result<Vec<_>, _>>()?;
    let status = Status {
        machine: answer.machine,
        version: answer.version,
        via,
        tier,
        at: moment(&answer.read_at)?,
        agent,
        items,
    };
    if SummaryView::of(Summary::of(&status)) != answer.summary {
        return Err(Unread::Summary);
    }
    Ok(status)
}

/// A tier's word.
fn tier(word: &str) -> Result<Tier, Unread> {
    [Tier::Anyone, Tier::Root]
        .into_iter()
        .find(|tier| tier.word() == word)
        .ok_or_else(|| Unread::Word {
            what: "tier",
            word: word.to_owned(),
        })
}

/// A moment in RFC 3339.
fn moment(text: &str) -> Result<Timestamp, Unread> {
    // As a view writes it alone: another spelling of the same moment is
    // no view's.
    text.parse()
        .ok()
        .filter(|moment: &Timestamp| moment.to_string() == text)
        .ok_or_else(|| Unread::Moment(text.to_owned()))
}

/// What `view` says of its item that cannot be.
fn contradiction(view: &ItemView, why: &'static str) -> Unread {
    Unread::Contradicted(Contradiction {
        item: view.id.clone(),
        why,
    })
}

/// One item of a view of tier `tier`, read back.
fn item(
    view: &ItemView,
    tier: Tier,
    entries: fn(&str) -> Option<&'static Entry>,
) -> Result<Item, Unread> {
    let seen = view.value_for.is_none();
    let id = if seen {
        ItemId::read(&view.id).map_err(Unread::Item)?
    } else {
        ItemId::withheld_of(crate::table::row(&view.id).ok_or_else(|| {
            Unread::Item(Unnamed::Unknown {
                identifier: view.id.clone(),
            })
        })?)
    };
    let spec = id.spec();
    if seen != (tier >= spec.tier) {
        return Err(contradiction(
            view,
            "whether its value is told is not its row's tier's",
        ));
    }
    let verdict = view
        .verdict
        .as_deref()
        .map(|word| {
            verdict(word).ok_or_else(|| Unread::Word {
                what: "verdict",
                word: word.to_owned(),
            })
        })
        .transpose()?;
    let entry = view
        .entry
        .as_deref()
        .map(|id| entries(id).ok_or_else(|| Unread::Entry(id.to_owned())))
        .transpose()?;
    let assessment = if seen {
        assessment(view, verdict)?
    } else {
        unseen(view, verdict)?
    };
    let judged = Judged::told(assessment, entry, view.state.clone().map(Cow::Owned));
    let details = view
        .details
        .iter()
        .flatten()
        .map(|fact| {
            Ok(Detail {
                fact: fact_of(fact)?,
                tier,
            })
        })
        .collect::<Result<Vec<_>, Unread>>()?;
    let dependents = view
        .dependents
        .iter()
        .flatten()
        .map(|dependent| ItemId::read(dependent).map_err(Unread::Item))
        .collect::<Result<Vec<_>, _>>()?;
    let told = Told {
        details_withheld: view.details_withheld.unwrap_or(0),
        dependents_counted: view.dependents_withheld.unwrap_or(0),
    };
    let item = Item::new(id, judged)
        .with_details(details)
        .with_dependents(dependents)
        .with_told(told);
    // What it was read as says, to its tier, exactly what was read: its
    // category, title, verdict, what to do -- its entry's, for its state --
    // and what is told and withheld of it are its row's and its reading's,
    // never the view's own word.
    if ItemView::of(&item, tier) != *view {
        return Err(contradiction(
            view,
            "it is not what its tier is told of what it says",
        ));
    }
    Ok(item)
}

/// What a seen item's view says of its reading, with its verdict.
fn assessment(view: &ItemView, verdict: Option<Verdict>) -> Result<Assessment, Unread> {
    match (&view.facts, &view.unknown, &view.absent, verdict) {
        (Some(facts), None, None, Some(verdict)) => {
            let at = view.read_at.as_deref().ok_or_else(|| {
                contradiction(view, "it was judged and not said when it was read")
            })?;
            Ok(Assessment::Judged {
                verdict,
                facts: facts.iter().map(fact_of).collect::<Result<_, _>>()?,
                at: moment(at)?,
                as_of: view.as_of.as_deref().map(moment).transpose()?,
            })
        }
        (None, Some(unknown), None, Some(Verdict::Unknown))
            if view.read_at.is_none() && view.as_of.is_none() =>
        {
            Ok(Assessment::Unknown(cause(view, unknown)?))
        }
        (None, None, Some(absent), None) if view.read_at.is_none() && view.as_of.is_none() => {
            Ok(Assessment::Absent(Absence {
                because: Cow::Owned(absent.because.clone()),
                look: absent.look.clone(),
            }))
        }
        _ => Err(contradiction(
            view,
            "its verdict and what it says of its reading do not agree",
        )),
    }
}

/// What the view of an item a tier does not see says of its reading: its
/// verdict, and that the agent's absence made it unknown, where it did --
/// never a value.
fn unseen(view: &ItemView, verdict: Option<Verdict>) -> Result<Assessment, Unread> {
    if view.facts.is_some()
        || view.absent.is_some()
        || view.state.is_some()
        || view.remedy.is_some()
        || view.remedy_command.is_some()
        || view.details.is_some()
        || view.details_withheld.is_some()
        || view.dependents.is_some()
        || view.dependents_withheld.is_some()
        || view.read_at.is_some()
        || view.as_of.is_some()
    {
        return Err(contradiction(
            view,
            "a value is told of an item whose value is not",
        ));
    }
    match (&view.unknown, verdict) {
        (None, verdict) => Ok(Assessment::Withheld(verdict)),
        (Some(unknown), Some(Verdict::Unknown))
            if unknown.why.is_none() && unknown.at.is_none() && unknown.cause == "agent" =>
        {
            Ok(Assessment::Unknown(Cause::Unreadable(Unreadable::Agent)))
        }
        (Some(_), _) => Err(contradiction(
            view,
            "a cause other than the agent's absence is told of an item whose value is not",
        )),
    }
}

/// Why an unknown item is unknown.
fn cause(view: &ItemView, unknown: &UnknownView) -> Result<Cause, Unread> {
    let at = || {
        unknown
            .at
            .as_deref()
            .ok_or_else(|| contradiction(view, "its cause names no moment"))
            .and_then(moment)
    };
    let alone = |cause: Cause| {
        if unknown.at.is_none() {
            Ok(cause)
        } else {
            Err(contradiction(
                view,
                "its cause names a moment it has none of",
            ))
        }
    };
    if unknown.why.is_some() && unknown.cause != "unreadable" {
        return Err(contradiction(
            view,
            "its cause gives a reason it has none of",
        ));
    }
    match unknown.cause.as_str() {
        "unreadable" => match &unknown.why {
            Some(why) => alone(Cause::Unreadable(Unreadable::Source { why: why.clone() })),
            None => Err(contradiction(view, "an unreadable source gives no reason")),
        },
        "agent" => alone(Cause::Unreadable(Unreadable::Agent)),
        "stale" => Ok(Cause::Stale { at: at()? }),
        "expired" => Ok(Cause::Expired { as_of: at()? }),
        "undated" => alone(Cause::Undated),
        "ahead" => Ok(Cause::Ahead { at: at()? }),
        word => Err(Unread::Word {
            what: "cause of an unknown",
            word: word.to_owned(),
        }),
    }
}

/// A fact, read back.
fn fact_of(view: &FactView) -> Result<Fact, Unread> {
    let shape = || Unread::Word {
        what: "value of its kind",
        word: format!("{} {}", view.kind, view.value),
    };
    let whole = || view.value.as_u64().ok_or_else(shape);
    let member = |name: &str| view.value.get(name).and_then(atomos_json::Value::as_u64);
    let text = || view.value.as_str().ok_or_else(shape);
    let value = match view.kind.as_str() {
        "count" => Value::Count(whole()?),
        "bytes" => Value::Bytes(whole()?),
        "bytes_per_second" => Value::BytesPerSecond(whole()?),
        "ratio" => match (member("part"), member("whole")) {
            (Some(part), Some(whole)) if members(&view.value) == 2 => Value::Ratio { part, whole },
            _ => return Err(shape()),
        },
        "duration" => match (
            member("seconds"),
            member("nanoseconds").and_then(|nanoseconds| u32::try_from(nanoseconds).ok()),
        ) {
            (Some(seconds), Some(nanoseconds))
                if nanoseconds < 1_000_000_000 && members(&view.value) == 2 =>
            {
                Value::Duration(Duration::new(seconds, nanoseconds))
            }
            _ => return Err(shape()),
        },
        "moment" => Value::Moment(moment(text()?)?),
        "word" => Value::Word(Cow::Owned(text()?.to_owned())),
        "name" => Value::Name(text()?.to_owned()),
        "finding" => Value::Finding(finding(text()?).ok_or_else(shape)?),
        word => {
            return Err(Unread::Word {
                what: "kind of a fact's value",
                word: word.to_owned(),
            });
        }
    };
    Ok(Fact {
        term: Cow::Owned(view.term.clone()),
        value,
    })
}

/// How many members a JSON object has; none for any other value.
fn members(value: &atomos_json::Value) -> usize {
    value.as_object().map_or(0, atomos_json::Map::len)
}

/// A build finding's kind, by its word.
fn finding(word: &str) -> Option<atomos_catalogue::Kind> {
    use atomos_catalogue::Kind;
    [
        Kind::Held,
        Kind::Operational,
        Kind::Information,
        Kind::Refused,
    ]
    .into_iter()
    .find(|kind| kind.word() == word)
}
