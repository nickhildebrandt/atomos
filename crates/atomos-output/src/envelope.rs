// SPDX-License-Identifier: Apache-2.0

//! The one form of every `--json` answer (roadmap M3.19): a command's
//! `result`, and the `findings` it said beside it, in one envelope -- with no
//! version or format number in it: none is written before 1.0 (the owner's
//! decision of 2026-12-23, 08:09; Q-535).
//!
//! ```json
//! {"result": {...},
//!  "findings": [{"id": "not-assessed", "kind": "operational", "text": "..."}]}
//! ```
//!
//! A finding is written in the catalogue's one shape (CONTRIBUTING §6a,
//! [decision 0154](../../../docs/decisions/0154-one-taxonomy-of-findings.md)),
//! whichever command said it: its identifier, its kind, its subject where
//! its entry has one, its severity where the risk analysis judged one, its
//! text, and the reason it was acknowledged with where it was -- its
//! identifier and kind its entry's ([`Finding::entry`]).
//!
//! An answer that cannot be written is an error the command returns
//! ([`written`]), never an empty document that exits as if it answered
//! (§6a).

use serde::Serialize;

/// One finding a command said beside its result, in the catalogue's one
/// shape: of its entry, by construction, whose identifier and kind it is
/// written with -- never a string a caller wrote (roadmap M3.114).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Finding<'a> {
    /// Its entry of the catalogue: `not-assessed`.
    pub entry: &'static atomos_catalogue::Entry,
    /// Which of its entry's subjects it is about -- the pool, the network,
    /// `service web` -- as an acknowledgement names it; absent where its
    /// entry raises it once at most.
    pub subject: Option<&'a str>,
    /// How severe it is; absent where the risk analysis did not judge it.
    pub severity: Option<atomos_catalogue::Severity>,
    /// What it says, about what.
    pub text: &'a str,
    /// The reason the configuration acknowledged it with; absent where it is
    /// not acknowledged.
    pub because: Option<&'a str>,
}

impl Serialize for Finding<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        Written {
            id: self.entry.id,
            kind: self.entry.kind.word(),
            subject: self.subject,
            severity: self.severity.map(atomos_catalogue::Severity::word),
            text: self.text,
            because: self.because,
        }
        .serialize(serializer)
    }
}

/// A finding as it is written.
#[derive(Serialize)]
struct Written<'a> {
    /// Its entry's identifier in the catalogue.
    id: &'static str,
    /// Its entry's kind, as the catalogue's table names it: `held until
    /// acknowledged`, `operational`, `information` or `refused`.
    kind: &'static str,
    /// Its subject.
    #[serde(skip_serializing_if = "Option::is_none")]
    subject: Option<&'a str>,
    /// Its severity, as the one severity of atomos words it (`low` to
    /// `critical`).
    #[serde(skip_serializing_if = "Option::is_none")]
    severity: Option<&'static str>,
    /// What it says.
    text: &'a str,
    /// Its reason.
    #[serde(skip_serializing_if = "Option::is_none")]
    because: Option<&'a str>,
}

/// The envelope, as it is written.
#[derive(Serialize)]
struct Envelope<'a, R> {
    /// What the command answers.
    result: &'a R,
    /// What it said beside it.
    findings: &'a [Finding<'a>],
}

/// The answer of `result` with `findings` beside it, as `--json` writes it:
/// indented, members in their order, and its line's end.
///
/// # Errors
///
/// [`atomos_json::Error`], where `result` does not serialise -- a map whose
/// keys are no strings, or a type's own serialisation that fails: the
/// command says so and fails, rather than answering nothing as if it had
/// answered.
pub fn written<R: Serialize>(
    result: &R,
    findings: &[Finding<'_>],
) -> Result<String, atomos_json::Error> {
    let mut text = atomos_json::to_string_pretty(&Envelope { result, findings })?;
    text.push('\n');
    Ok(text)
}

#[cfg(test)]
mod tests {
    use serde::{Serialize, Serializer};

    use super::{Finding, written};

    /// A result whose own serialisation fails, as a type's may.
    struct Unwritable;

    impl Serialize for Unwritable {
        fn serialize<S: Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("this result cannot be written"))
        }
    }

    #[test]
    fn an_answer_is_its_result_and_its_findings_in_the_catalogue_s_shape() {
        // Requirement: every `--json` answer is one envelope, its findings
        // in the catalogue's one shape (roadmap M3.19, decision 0154).
        // Technique: partition of a finding's optional members -- both
        // there, both absent. Oracle: the envelope's specification, member
        // for member and in order.
        static HELD: atomos_catalogue::Entry = atomos_catalogue::Entry {
            id: "below-recommended-memory",
            category: atomos_catalogue::Category::Hardware,
            kind: atomos_catalogue::Kind::Held,
            known: atomos_catalogue::Known::Hardware,
            subject: None,
            title: "Less memory than recommended",
            impact: Some(atomos_catalogue::Severity::Medium),
            explanation: atomos_catalogue::Explanation::Written(&atomos_catalogue::Written {
                says: "It says something.",
                matters: "It matters.",
                example: None,
                remedy: "Mend it.",
            }),
            message_id: None,
        };
        static INFORMATION: atomos_catalogue::Entry = atomos_catalogue::Entry {
            id: "feeds-reproduced",
            category: atomos_catalogue::Category::Scan,
            kind: atomos_catalogue::Kind::Information,
            known: atomos_catalogue::Known::Operation,
            subject: None,
            title: "A reproduction",
            impact: None,
            explanation: atomos_catalogue::Explanation::Written(&atomos_catalogue::Written {
                says: "It says something.",
                matters: "It matters.",
                example: None,
                remedy: "Mend it.",
            }),
            message_id: None,
        };
        let findings = [
            Finding {
                entry: &HELD,
                subject: Some("data"),
                severity: Some(atomos_catalogue::Severity::High),
                text: "4 GiB of memory, and the image recommends 8",
                because: Some("a test machine"),
            },
            Finding {
                entry: &INFORMATION,
                subject: None,
                severity: None,
                text: "a reproduction",
                because: None,
            },
        ];
        let text = written(&atomos_json::json!({"images": []}), &findings).expect("written");
        assert_eq!(
            text,
            "{\n  \"result\": {\n    \"images\": []\n  },\n  \"findings\": [\n    \
             {\n      \"id\": \"below-recommended-memory\",\n      \"kind\": \"held until \
             acknowledged\",\n      \"subject\": \"data\",\n      \"severity\": \"high\",\n      \"text\": \"4 GiB of memory, and \
             the image recommends 8\",\n      \"because\": \"a test machine\"\n    },\n    {\n      \
             \"id\": \"feeds-reproduced\",\n      \"kind\": \"information\",\n      \"text\": \"a \
             reproduction\"\n    }\n  ]\n}\n"
        );
        let read: atomos_json::Value = atomos_json::from_str(&text).expect("JSON");
        assert!(read.get("version").is_none(), "no version before 1.0");
    }

    #[test]
    fn an_answer_of_no_findings_says_an_empty_list() {
        // Requirement: a list is `[]` where it is empty, never absent (the
        // API standard). Technique: boundary, no finding. Oracle: the
        // standard.
        let text = written(&1, &[]).expect("written");
        assert_eq!(text, "{\n  \"result\": 1,\n  \"findings\": []\n}\n");
    }

    #[test]
    fn a_result_that_cannot_be_written_is_an_error_not_an_empty_answer() {
        // Requirement: a serialisation failure is said and fails the
        // command (CONTRIBUTING §6a). Technique: error guessing, a result
        // whose serialisation fails. Oracle: the error serde reports.
        let refused = written(&Unwritable, &[]).expect_err("no answer");
        assert_eq!(refused.to_string(), "this result cannot be written");
    }
}
