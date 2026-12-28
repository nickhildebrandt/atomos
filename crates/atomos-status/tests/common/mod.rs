// SPDX-License-Identifier: Apache-2.0

//! What the tests of the status model share: a moment to judge at, a
//! runtime check that gives the verdict it is told, and items made from
//! the table's rows.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use std::time::Duration;

use atomos_catalogue::runtime::{self, Bound, Check, Exact, Measure, Threshold, Worse};
use atomos_catalogue::status::Verdict;
use atomos_catalogue::{Category, Entry, Kind, Known};
use atomos_status::table::{ItemId, Spec};
use atomos_status::{Fact, Freshness, Item, Reading, Rule, Stated, Timestamp, judge};

/// The moment every test judges at: 2026-12-26 14:02 UTC.
pub(crate) fn now() -> Timestamp {
    Timestamp::from_second(1_798_293_720).expect("a moment")
}

/// A moment `seconds` before [`now`].
pub(crate) fn ago(seconds: i64) -> Timestamp {
    Timestamp::from_second(1_798_293_720 - seconds).expect("a moment")
}

/// How old a test's readings may be: a minute, with no bound on what they
/// were told as of.
pub(crate) const FRESHNESS: Freshness = Freshness {
    read_within: Duration::from_mins(1),
    told_within: None,
};

/// How old a test's told facts may be besides: a day.
pub(crate) const DATED: Freshness = Freshness {
    told_within: Some(Duration::from_hours(24)),
    ..FRESHNESS
};

/// The catalogue entry the tests' check is: one for every item, as no
/// runtime check is.
pub(crate) static ENTRY: Entry = Entry {
    id: "test-check",
    category: Category::Reliability,
    kind: Kind::Operational,
    known: Known::Operation,
    subject: None,
    title: "The tests' check",
    impact: None,
    explanation: atomos_catalogue::Explanation::Check(&CHECK),
    message_id: None,
};

/// The entry of the catalogue `id` names, the tests' own among them: what
/// a view of the tests' statuses is read back by.
pub(crate) fn entries(id: &str) -> Option<&'static Entry> {
    if id == ENTRY.id {
        Some(&ENTRY)
    } else {
        runtime::entries::entry(id)
    }
}

/// The tests' check: [`REMEDY`] is what to do at a warning and a fault,
/// and where its source was not read within its bounds.
static CHECK: Check = Check {
    item: "health",
    evaluator: "none: a test tells the verdict",
    inputs: &[],
    rule: runtime::Rule::Bounds(&BOUNDS),
    explanation: "The tests' check, whose verdict a test tells.",
    unreadable: REMEDY,
};

/// The tests' check's bounds, each saying [`REMEDY`].
static BOUNDS: Threshold = Threshold {
    name: "test-told",
    quantity: "what a test tells",
    measure: Measure::Count,
    worse: Worse::Higher,
    notice: None,
    warning: Some(Bound {
        at: Exact::whole(1),
        remedy: REMEDY,
    }),
    fault: Some(Bound {
        at: Exact::whole(2),
        remedy: REMEDY,
    }),
    window: "as told",
    source: "the tests",
    vectors: &[],
    readers: &[],
};

/// What the tests' check says to do about each problem: its entry's text,
/// whatever the item.
pub(crate) const REMEDY: runtime::Action = runtime::Action::said(
    "Do what the entry test-check says; until then the item stays a problem.",
);

/// A runtime check that gives the verdict it is told, whatever it reads:
/// what a test needs to reach every verdict.
pub(crate) struct Told(pub(crate) Verdict);

impl Rule<Vec<Fact>> for Told {
    fn verdict(&self, _value: &Vec<Fact>) -> Verdict {
        self.0
    }

    fn freshness(&self) -> Freshness {
        FRESHNESS
    }

    fn entry(&self) -> Option<&'static Entry> {
        Some(&ENTRY)
    }

    fn state(&self, _value: &Vec<Fact>) -> Option<&'static str> {
        None
    }
}

/// The check [`Told`] is, its facts told as of a moment no older than a
/// day.
pub(crate) struct Dated(pub(crate) Verdict);

impl Rule<Vec<Fact>> for Dated {
    fn verdict(&self, value: &Vec<Fact>) -> Verdict {
        Told(self.0).verdict(value)
    }

    fn freshness(&self) -> Freshness {
        DATED
    }

    fn entry(&self) -> Option<&'static Entry> {
        Told(self.0).entry()
    }

    fn state(&self, value: &Vec<Fact>) -> Option<&'static str> {
        Told(self.0).state(value)
    }
}

/// A fresh reading of `facts`.
pub(crate) fn read(facts: Vec<Fact>) -> Reading<Vec<Fact>> {
    Reading::Read {
        value: facts,
        at: ago(5),
        as_of: None,
    }
}

/// The identifier of a row, with `subject` where the row has one.
pub(crate) fn id(spec: &'static Spec, subject: &str) -> ItemId {
    match spec.subject {
        Some(_) => ItemId::about(spec, subject).expect("a row with a subject"),
        None => ItemId::of(spec).expect("a row of one item"),
    }
}

/// An item of a row, its reading judged by a check that gives `verdict`.
pub(crate) fn item(
    spec: &'static Spec,
    subject: &str,
    reading: &Reading<Vec<Fact>>,
    verdict: Verdict,
) -> Item {
    Item::new(id(spec, subject), judge(reading, &Told(verdict), now()))
}

/// An item of a row whose facts are only said: fine where read within a
/// minute, with no entry and nothing to do.
pub(crate) fn said(spec: &'static Spec, reading: &Reading<Vec<Fact>>) -> Item {
    let rule = Stated {
        freshness: FRESHNESS,
    };
    Item::new(id(spec, ""), judge(reading, &rule, now()))
}

/// A check of the runtime catalogue that judges by its source's states:
/// the state the first word of the facts says, judged by the entry's own
/// list.
pub(crate) struct Stating(pub(crate) &'static Entry);

impl Rule<Vec<Fact>> for Stating {
    fn verdict(&self, value: &Vec<Fact>) -> Verdict {
        match (self.state(value), self.0.check()) {
            (Some(word), Some(check)) => check.judge(&runtime::Observed::State(word)),
            _ => Verdict::Unknown,
        }
    }

    fn freshness(&self) -> Freshness {
        FRESHNESS
    }

    fn entry(&self) -> Option<&'static Entry> {
        Some(self.0)
    }

    fn state(&self, value: &Vec<Fact>) -> Option<&'static str> {
        value.iter().find_map(|fact| match &fact.value {
            atomos_status::Value::Word(std::borrow::Cow::Borrowed(word)) => Some(*word),
            _ => None,
        })
    }
}
