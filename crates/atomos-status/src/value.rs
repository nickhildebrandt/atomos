// SPDX-License-Identifier: Apache-2.0

//! What an item says: facts, each a term and a typed value -- never a
//! sentence. The model carries values; the words around them are the
//! renderers', and the explanations and what to do the catalogue's.
//!
//! A value is said in the units the metrics are named in (Prometheus's base
//! units, roadmap M7.57) and written for a person by one function each: a
//! size by `atomos_output::size`, a span of time by `atomos_output::span`.

use std::borrow::Cow;
use std::time::Duration;

use atomos_terminal_text::Foreign;
use jiff::Timestamp;

use crate::item::Tier;

/// A typed value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// How many: units failed, devices well.
    Count(u64),
    /// A size, in bytes.
    Bytes(u64),
    /// A rate, in bytes a second: a link's speed.
    BytesPerSecond(u64),
    /// A share: `part` of `whole`, exactly.
    Ratio {
        /// The part.
        part: u64,
        /// The whole.
        whole: u64,
    },
    /// A span of time: an offset, a period, what is left.
    Duration(Duration),
    /// A moment: when a scrub ran, when a certificate expires.
    Moment(Timestamp),
    /// A state, one of a closed set its source names: `online`,
    /// `degraded`, `synchronised` -- the reader's own word, or one read back
    /// from the agent's answer.
    Word(Cow<'static, str>),
    /// A name or a text the machine holds -- a pool's, a unit's, a version
    /// -- which is shown escaped, never obeyed by a terminal.
    Name(String),
    /// A build finding's kind, as decision 0154 names it: a finding the
    /// image carries keeps its own scale, shown in its place, never mapped
    /// onto the verdicts.
    Finding(atomos_catalogue::Kind),
}

impl Value {
    /// The value as a person reads it, a name escaped.
    #[must_use]
    pub fn text(&self) -> String {
        match self {
            Self::Count(count) => count.to_string(),
            Self::Bytes(bytes) => atomos_output::size(*bytes),
            Self::BytesPerSecond(rate) => bits_per_second(*rate),
            Self::Ratio { part, whole } => percent(*part, *whole),
            Self::Duration(span) => atomos_output::span(*span),
            Self::Moment(moment) => moment_text(*moment),
            Self::Word(word) => Foreign::from(word.as_ref()).escaped(),
            Self::Name(name) => Foreign::from(name.as_str()).escaped(),
            Self::Finding(kind) => kind.word().to_owned(),
        }
    }
}

/// A rate as a link's speed is said, in bits: `100 Mbit/s`, `10 Gbit/s`.
fn bits_per_second(rate: u64) -> String {
    const UNITS: [&str; 4] = ["kbit/s", "Mbit/s", "Gbit/s", "Tbit/s"];
    let bits = u128::from(rate) * 8;
    if bits < 1_000 {
        return format!("{bits} bit/s");
    }
    let mut unit = 0;
    let mut divisor: u128 = 1_000;
    while bits >= divisor * 1_000 && unit + 1 < UNITS.len() {
        divisor *= 1_000;
        unit += 1;
    }
    // In tenths, rounded, and in integers; a whole number without them.
    let tenths = (bits * 10 + divisor / 2) / divisor;
    if tenths % 10 == 0 {
        format!("{} {}", tenths / 10, UNITS[unit])
    } else {
        format!("{}.{} {}", tenths / 10, tenths % 10, UNITS[unit])
    }
}

/// A share in whole percent, rounded half up; nought of nought said as it
/// is, never as a percentage of nothing.
fn percent(part: u64, whole: u64) -> String {
    if whole == 0 {
        return format!("{part} of 0");
    }
    let percent = (u128::from(part) * 200 + u128::from(whole)) / (u128::from(whole) * 2);
    format!("{percent} %")
}

/// A moment as a person reads it, to the minute, in UTC and said so:
/// `2026-12-01 14:02 UTC`.
pub(crate) fn moment_text(moment: Timestamp) -> String {
    moment.strftime("%Y-%m-%d %H:%M UTC").to_string()
}

/// One fact: what a value is, and the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fact {
    /// What the value is, one or two words: `used`, `offset`, `state` --
    /// the reader's own words, or ones read back from the agent's answer.
    pub term: Cow<'static, str>,
    /// The value.
    pub value: Value,
}

impl Fact {
    /// The fact as a person reads it: its term, then its value.
    #[must_use]
    pub fn text(&self) -> String {
        format!("{} {}", self.term_text(), self.value.text())
    }

    /// Its term as a person reads it: escaped as every text that may come
    /// from the agent's answer is.
    #[must_use]
    pub fn term_text(&self) -> String {
        Foreign::from(self.term.as_ref()).escaped()
    }
}

/// A value read that says itself as facts: what a reading's value gives
/// an item to show.
pub trait Facts {
    /// The facts, in the order a person reads them, the most telling first:
    /// the first page shows as many as fit.
    fn facts(&self) -> Vec<Fact>;
}

impl Facts for Vec<Fact> {
    fn facts(&self) -> Vec<Fact> {
        self.clone()
    }
}

/// A fact of an item's details, with the least tier that sees it: an item
/// anyone sees may hold details only root sees -- a pool's health is
/// anyone's, the names of its files with permanent errors root's. A detail
/// is never seen below its item's own tier, whatever tier it names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detail {
    /// The fact.
    pub fact: Fact,
    /// The least tier that sees it.
    pub tier: Tier,
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use jiff::Timestamp;

    use super::{Fact, Facts, Value};

    /// Verifies: REQ-STATUS-11. Technique: partition, boundary. Oracle: specification.
    ///
    /// One value of each kind, and the bounds of a rate's units and a
    /// share's rounding.
    #[test]
    fn every_value_reads_in_its_unit() {
        let moment = Timestamp::from_second(1_796_133_720).expect("a moment");
        let cases = [
            (Value::Count(3), "3"),
            (Value::Bytes(3 << 30), "3.0 GiB"),
            (Value::BytesPerSecond(124), "992 bit/s"),
            (Value::BytesPerSecond(125), "1 kbit/s"),
            (Value::BytesPerSecond(12_500_000), "100 Mbit/s"),
            (Value::BytesPerSecond(1_250_000_000), "10 Gbit/s"),
            (Value::BytesPerSecond(312_500_000), "2.5 Gbit/s"),
            (Value::BytesPerSecond(u64::MAX), "147573952.6 Tbit/s"),
            (
                Value::Ratio {
                    part: 83,
                    whole: 100,
                },
                "83 %",
            ),
            (
                Value::Ratio {
                    part: 1,
                    whole: 200,
                },
                "1 %",
            ),
            (
                Value::Ratio {
                    part: 1,
                    whole: 201,
                },
                "0 %",
            ),
            (Value::Ratio { part: 0, whole: 0 }, "0 of 0"),
            (Value::Duration(Duration::from_micros(400)), "0.4 ms"),
            (Value::Moment(moment), "2026-12-01 14:02 UTC"),
            (Value::Word("degraded".into()), "degraded"),
            (Value::Name("tank".to_owned()), "tank"),
            (
                Value::Finding(atomos_catalogue::Kind::Held),
                "held until acknowledged",
            ),
        ];
        for (value, said) in cases {
            assert_eq!(value.text(), said, "{value:?}");
        }
    }

    /// Verifies: REQ-STATUS-15. Technique: partition. Oracle: specification.
    ///
    /// A name holding a terminal's control sequence is shown escaped, its
    /// escape character never written.
    #[test]
    fn a_name_from_the_machine_is_shown_escaped() {
        let text = Value::Name("tank\u{1b}[2J".to_owned()).text();
        assert_eq!(text, "tank\\x1b[2J");
        assert!(!text.contains('\u{1b}'));
    }

    /// Verifies: REQ-STATUS-11. Technique: partition. Oracle: specification.
    ///
    /// A fact is its term and its value; a list of facts says itself.
    #[test]
    fn a_fact_reads_as_its_term_and_its_value() {
        let facts = vec![Fact {
            term: "used".into(),
            value: Value::Ratio {
                part: 83,
                whole: 100,
            },
        }];
        assert_eq!(facts.facts(), facts);
        assert_eq!(facts[0].text(), "used 83 %");
    }
}
