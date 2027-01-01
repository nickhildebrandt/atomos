// SPDX-License-Identifier: Apache-2.0

//! What a run of cargo-mutants says of its baseline in `outcomes.json`:
//! whether the workspace, unchanged, built and passed its tests. A run
//! whose baseline failed tested no mutant -- each would fail for the
//! baseline's reason -- and its lists say nothing of the tests (on the
//! router's VM every run from 2026-12-13 to 2026-12-22, archreview r6,
//! R6-1).
//!
//! The file holds an outcome a scenario: the baseline's scenario is the
//! string `"Baseline"`, a mutant's an object; the outcome's `summary` is
//! `"Success"` where the scenario passed. Its `end_time`, RFC 3339, is
//! written when the run ends.

use jiff::Timestamp;
use serde::Deserialize;

/// The outcomes of a run, as far as they are read.
#[derive(Deserialize)]
struct Outcomes {
    outcomes: Vec<Outcome>,
    end_time: Option<String>,
}

/// An outcome, as far as it is read.
#[derive(Deserialize)]
struct Outcome {
    scenario: atomos_json::Value,
    summary: String,
}

/// How a run's baseline ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Baseline {
    /// The workspace built and passed its tests: the run tested mutants.
    Passed,
    /// It did not, as cargo-mutants summarises it (`Failure`).
    Failed(String),
}

/// What a run's outcomes say of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    /// How its baseline ended.
    pub baseline: Baseline,
    /// When it ended, where it did.
    pub ended: Option<Timestamp>,
}

atomos_error::error! {
    /// What makes a text no outcomes of a run.
    #[derive(Debug, PartialEq, Eq)]
    pub enum Misread {
        /// No JSON of outcomes, from where its reader stopped: its line and
        /// column, never the text, which a value of the results could hold
        /// (§6) -- `atomos-json`'s message quotes what it was handed.
        #[error(
            "the text is no outcomes of cargo-mutants: out of form at line {line}, column {column}"
        )]
        Form {
            /// The line, from one.
            line: usize,
            /// The column, from one.
            column: usize,
        },
        /// Outcomes without the baseline's.
        #[error("the outcomes hold none of the baseline")]
        NoBaseline,
    }
}

/// How the baseline of the run whose `outcomes.json` is `text` ended, and
/// when the run did. An end time that is no time is no end.
///
/// # Errors
///
/// A text that is no outcomes, or outcomes without the baseline's.
pub fn read(text: &str) -> Result<Summary, Misread> {
    let outcomes: Outcomes = atomos_json::from_str(text).map_err(|error| Misread::Form {
        line: error.line(),
        column: error.column(),
    })?;
    let ended = outcomes
        .end_time
        .and_then(|ended| ended.parse::<Timestamp>().ok());
    let baseline = outcomes
        .outcomes
        .into_iter()
        .find(|outcome| outcome.scenario == "Baseline")
        .ok_or(Misread::NoBaseline)?;
    Ok(Summary {
        baseline: if baseline.summary == "Success" {
            Baseline::Passed
        } else {
            Baseline::Failed(baseline.summary)
        },
        ended,
    })
}

#[cfg(test)]
mod tests {
    use super::{Baseline, Misread, Summary, read};

    /// Specification (cargo-mutants 27's `outcomes.json`): the baseline's
    /// summary decides, wherever it stands among the mutants' outcomes.
    #[test]
    fn the_baseline_s_summary_says_whether_the_run_tested() {
        let mutant = r#"{"scenario":{"Mutant":{"name":"a.rs:1:1: replace + with -"}},"summary":"MissedMutant"}"#;
        let text = |summary: &str, end: &str| {
            format!(
                r#"{{"outcomes":[{mutant},{{"scenario":"Baseline","summary":"{summary}"}}],"total_mutants":1{end}}}"#
            )
        };
        assert_eq!(
            read(&text(
                "Success",
                r#","end_time":"2026-12-09T06:06:29.139611141Z""#
            ))
            .ok(),
            Some(Summary {
                baseline: Baseline::Passed,
                ended: Some("2026-12-09T06:06:29.139611141Z".parse().expect("a time")),
            })
        );
        assert_eq!(
            read(&text("Failure", "")).ok(),
            Some(Summary {
                baseline: Baseline::Failed("Failure".to_owned()),
                ended: None,
            })
        );
        assert_eq!(
            read(&text("Success", r#","end_time":"soon""#))
                .map(|summary| summary.ended)
                .ok(),
            Some(None)
        );
    }

    /// Partition of the texts that say no baseline.
    #[test]
    fn outcomes_without_a_baseline_are_refused() {
        assert_eq!(read("{"), Err(Misread::Form { line: 1, column: 1 }));
        assert_eq!(
            read(r#"{"outcomes":7}"#),
            Err(Misread::Form {
                line: 1,
                column: 13
            })
        );
        assert!(matches!(
            read(r#"{"outcomes":[{"scenario":{"Mutant":{}},"summary":"CaughtMutant"}]}"#),
            Err(Misread::NoBaseline)
        ));
    }

    /// Error guessing (§6): a value out of place is said by where it
    /// stands, never quoted -- `atomos-json`'s own message would say it.
    #[test]
    fn a_text_out_of_form_is_said_without_its_values() {
        let said = read(r#"{"outcomes":"a-secret-value"}"#)
            .map(|_| ())
            .map_err(|error| atomos_error::said(&error));
        assert_eq!(
            said,
            Err(
                "the text is no outcomes of cargo-mutants: out of form at line 1, column 28"
                    .to_owned()
            )
        );
    }
}
