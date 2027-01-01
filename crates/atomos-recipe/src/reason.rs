// SPDX-License-Identifier: Apache-2.0

//! Why a recipe sets a switch: a decision, a roadmap row, a measurement, or
//! a constraint of the upstream with where its release says so -- the kinds
//! archreview-r30 named. A measurement and a citation are the profile's
//! own types ([`super::profile::Measurement`], [`super::value::Citations`]);
//! a decision and a row are new here.
//!
//! A switch that departs from a decision is not decided by whoever writes
//! the recipe: it keeps its value and says the decision it departs from,
//! open until that decision's owner rules ([`Reason::Open`]) -- so the
//! golden of the line's plans, which prints every switch's reason, shows
//! every departure, and none passes for a decision.
//!
//! A switch states its reason, or the recipe does not parse
//! ([`super::system::Switch`]): so a builder's choice can be told from a
//! decision, and a departure from one is seen where it is written. A
//! reason is text for the review, not for the build: it is not part of the
//! plan, and so not of the recipe's key -- a changed reason rebuilds
//! nothing.

use serde::Deserialize;

use super::profile::Measurement;
use super::value::Citations;

/// A decision, by its identifier: a record of `docs/decisions/` by its
/// four digits (`0301`), an entry of the decision register
/// (`D-20261223-0640`, `D-20261223-0556-2`), or a settled question of
/// `docs/QUESTIONS.md` (`Q-647`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(try_from = "String")]
pub struct Decision(String);

impl Decision {
    /// The identifier as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A row of `docs/planning/roadmap.md`, by its identifier: `M24.18`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(try_from = "String")]
pub struct Row(String);

impl Row {
    /// The identifier as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

atomos_error::error! {
    /// Why a reason as written is not one.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unreasoned {
        /// No decision's identifier.
        #[error(
            "{0:?} is no decision: a record's four digits (0301), a register entry \
             (D-20261223-0640, D-20261223-0556-2) or a settled question (Q-647)"
        )]
        Decision(String),
        /// No roadmap row's identifier.
        #[error("{0:?} is no roadmap row: M, the milestone's number, a dot and the row's (M24.18)")]
        Row(String),
        /// None, or more than one, of the reason's kinds.
        #[error(
            "a reason is one of decision, row, measurement, upstream or open (a departure from a \
             decision, not yet ruled) -- exactly one: a switch says why it is set"
        )]
        NotOneKind,
    }
}

/// Whether `text` is one or more ASCII digits, and exactly `count` of them
/// where a count is given.
fn digits(text: &str, count: Option<usize>) -> bool {
    !text.is_empty()
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && count.is_none_or(|count| text.len() == count)
}

/// Whether `text` is a positive number written without a leading zero.
fn number(text: &str) -> bool {
    digits(text, None) && !text.starts_with('0')
}

/// Whether `text` is a settled question's number as `docs/QUESTIONS.md`
/// writes it: at least three digits, padded with zeros to three
/// (`Q-064`), never `000`, and no zero before a number of more.
fn question(text: &str) -> bool {
    match text.len() {
        3 => digits(text, Some(3)) && text != "000",
        4.. => number(text),
        _ => false,
    }
}

impl TryFrom<String> for Decision {
    type Error = Unreasoned;

    fn try_from(text: String) -> Result<Self, Unreasoned> {
        let record = digits(&text, Some(4)) && text != "0000";
        let question = text.strip_prefix("Q-").is_some_and(question);
        let register = text.strip_prefix("D-").is_some_and(|rest| {
            let mut parts = rest.split('-');
            let date = parts.next().is_some_and(|date| digits(date, Some(8)));
            let time = parts.next().is_some_and(|time| digits(time, Some(4)));
            let rest: Vec<&str> = parts.collect();
            date && time && (rest.is_empty() || (rest.len() == 1 && number(rest[0])))
        });
        if record || question || register {
            Ok(Self(text))
        } else {
            Err(Unreasoned::Decision(text))
        }
    }
}

impl TryFrom<String> for Row {
    type Error = Unreasoned;

    fn try_from(text: String) -> Result<Self, Unreasoned> {
        let well_formed = text
            .strip_prefix('M')
            .and_then(|rest| rest.split_once('.'))
            .is_some_and(|(milestone, row)| (milestone == "0" || number(milestone)) && number(row));
        if well_formed {
            Ok(Self(text))
        } else {
            Err(Unreasoned::Row(text))
        }
    }
}

/// Why a switch is set.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawReason")]
pub enum Reason {
    /// A decision says so.
    Decision(Decision),
    /// A roadmap row builds it.
    Row(Row),
    /// A measurement chose it.
    Measurement(Measurement),
    /// The upstream needs it, where its release says so.
    Upstream(Citations),
    /// It departs from this decision, and the departure is open: its
    /// owner has not ruled.
    Open(Decision),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReason {
    #[serde(default)]
    decision: Option<Decision>,
    #[serde(default)]
    row: Option<Row>,
    #[serde(default)]
    measurement: Option<Measurement>,
    #[serde(default)]
    upstream: Option<Citations>,
    #[serde(default)]
    open: Option<Decision>,
}

impl TryFrom<RawReason> for Reason {
    type Error = Unreasoned;

    fn try_from(raw: RawReason) -> Result<Self, Unreasoned> {
        let kinds: Vec<Self> = [
            raw.decision.map(Self::Decision),
            raw.row.map(Self::Row),
            raw.measurement.map(Self::Measurement),
            raw.upstream.map(Self::Upstream),
            raw.open.map(Self::Open),
        ]
        .into_iter()
        .flatten()
        .collect();
        let [reason] = <[Self; 1]>::try_from(kinds).map_err(|_| Unreasoned::NotOneKind)?;
        Ok(reason)
    }
}

impl Reason {
    /// The reason as a reviewer reads it, its citations at the release's
    /// `tag`: `decision 0261`, `row M24.18`, `measurement 0215`, `upstream
    /// INSTALL.md:357@openssl-3.5.10`, `departure from D-20261220-2110,
    /// open`.
    #[must_use]
    pub fn at(&self, tag: &str) -> String {
        match self {
            Self::Decision(decision) => format!("decision {}", decision.as_str()),
            Self::Row(row) => format!("row {}", row.as_str()),
            Self::Measurement(measurement) => format!("measurement {measurement}"),
            Self::Upstream(citations) => {
                let cited: Vec<String> =
                    citations.iter().map(|citation| citation.at(tag)).collect();
                format!("upstream {}", cited.join(" "))
            }
            Self::Open(decision) => format!("departure from {}, open", decision.as_str()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Decision, Reason, Row};

    fn reason(text: &str) -> Result<Reason, atomos_yaml::Error> {
        atomos_yaml::read(text)
    }

    /// Requirement: a switch's reason is a decision, a roadmap row, a
    /// measurement or an upstream constraint with its citation -- the
    /// format's one vocabulary of justification (brief recipeeffective,
    /// item 1), or an open departure from a decision, never decided by
    /// the recipe. Technique: equivalence partitioning, one class a kind and
    /// one a malformed identifier of each. Oracle: the identifiers'
    /// grammars -- `docs/decisions/` names records by four digits, the
    /// register `D-<date>-<time>[-n]`, `docs/QUESTIONS.md` `Q-<n>`, the
    /// roadmap `M<milestone>.<row>`.
    #[test]
    fn a_reason_is_one_kind_of_justification_by_its_identifier() {
        for (text, said) in [
            ("decision: \"0261\"\n", "decision 0261"),
            ("decision: D-20261223-0640\n", "decision D-20261223-0640"),
            (
                "decision: D-20261223-0556-2\n",
                "decision D-20261223-0556-2",
            ),
            ("decision: Q-647\n", "decision Q-647"),
            // As the register pads a question's number to three digits.
            ("decision: Q-064\n", "decision Q-064"),
            ("decision: Q-001\n", "decision Q-001"),
            ("decision: Q-1000\n", "decision Q-1000"),
            ("row: M24.18\n", "row M24.18"),
            ("row: M0.77\n", "row M0.77"),
            ("measurement: 215\n", "measurement 0215"),
            (
                "open: D-20261220-2110\n",
                "departure from D-20261220-2110, open",
            ),
            (
                "upstream: [INSTALL.md:357]\n",
                "upstream INSTALL.md:357@openssl-3.5.10",
            ),
        ] {
            let read = reason(text).unwrap_or_else(|error| {
                panic!("{text}: {}", atomos_error::said(&error));
            });
            assert_eq!(read.at("openssl-3.5.10"), said);
        }
        for (text, says) in [
            ("{}\n", "exactly one"),
            ("decision: \"0261\"\nrow: M24.2\n", "exactly one"),
            ("decision: \"261\"\n", "no decision"),
            ("decision: \"0000\"\n", "no decision"),
            ("decision: D-2026122-0640\n", "no decision"),
            ("decision: D-20261223-064\n", "no decision"),
            ("decision: D-20261223-0640-0\n", "no decision"),
            ("decision: D-20261223-0640-2-1\n", "no decision"),
            ("decision: Q-07\n", "no decision"),
            ("decision: Q-64\n", "no decision"),
            ("decision: Q-000\n", "no decision"),
            ("decision: Q-0647\n", "no decision"),
            ("decision: Q-6a7\n", "no decision"),
            ("decision: R30-4\n", "no decision"),
            ("row: M24\n", "no roadmap row"),
            ("row: M24.0\n", "no roadmap row"),
            ("row: N24.1\n", "no roadmap row"),
            ("row: M01.1\n", "no roadmap row"),
            ("measurement: 0\n", "measurement"),
            ("upstream: []\n", "says nowhere"),
            ("why: \"taste\"\n", "unknown field"),
        ] {
            let refused = reason(text).expect_err(text);
            assert!(
                atomos_error::said(&refused).contains(says),
                "{text}: {}",
                atomos_error::said(&refused)
            );
        }
        assert_eq!(
            Decision::try_from("0301".to_owned()).map(|decision| decision.as_str().to_owned()),
            Ok("0301".to_owned())
        );
        assert_eq!(
            Row::try_from("M24.2".to_owned()).map(|row| row.as_str().to_owned()),
            Ok("M24.2".to_owned())
        );
    }
}
