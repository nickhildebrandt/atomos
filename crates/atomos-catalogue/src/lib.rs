// SPDX-License-Identifier: Apache-2.0

//! The shape of the catalogue of findings (CONTRIBUTING §6a,
//! [decision 0154](../../../docs/decisions/0154-one-taxonomy-of-findings.md),
//! roadmap M3.114): what one entry is -- its identifier, its [`Category`],
//! its [`Kind`], where it is first [`Known`] and its own impact -- and the
//! one [`Severity`] of atomos.
//!
//! A leaf beneath `atomos-output`, so that every diagnostic a tool says is
//! said as an entry by construction: `atomos-output` takes a
//! `&'static Entry` wherever it says a finding, and its label -- `warning[...]`,
//! `note[...]`, `error[...]` -- comes from the entry's kind, never from a
//! string a caller wrote. The entries themselves are `atomos-config`'s
//! `warnings` module, where the configuration's findings are raised.
//!
//! Beside them, [`status`]: the verdicts and the categories a machine's
//! status is said in (decision 0302).

#![forbid(unsafe_code)]

pub mod status;

use std::fmt;

/// What a finding is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Category {
    /// The machine is less safe than it could be, or than it looks.
    Security,
    /// The machine or its data survives less than it could: a fault, a
    /// lost disk, a lost site.
    Reliability,
    /// The configuration says something it likely does not mean, or that the
    /// machine cannot keep.
    Sense,
    /// What the configuration says and nothing builds yet.
    Unbuilt,
    /// What a command met on the machine it ran on, or did on its own: the
    /// archive, the cache, the files beside the configuration.
    Build,
    /// A machine's hardware below what its image recommends: raised where
    /// the hardware is known -- by the installer, by `atomos doctor` and on
    /// the machine before an update -- never by a build, which knows no
    /// machine's hardware and so never says an acknowledgement of one
    /// answers nothing; refused by the installer until acknowledged
    /// (decision 0099).
    Hardware,
    /// What a test could not show.
    Test,
    /// What a vulnerability scan could not show: a scan that holds no
    /// verdict on all of an image (decision 0075).
    Scan,
}

/// As a page and the overview name it.
impl fmt::Display for Category {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Security => "security",
            Self::Reliability => "reliability",
            Self::Sense => "configuration sense",
            Self::Unbuilt => "not built yet",
            Self::Build => "the run",
            Self::Hardware => "the hardware",
            Self::Test => "the test",
            Self::Scan => "the scan",
        })
    }
}

/// What a finding does (decision 0154): whether it stops the command, and
/// whether and where it is acknowledged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// About the configuration's described desired state: `validate`,
    /// `build` -- and, for the hardware, the installer -- stop until the
    /// configuration acknowledges it with a reason, bound to its subject.
    Held,
    /// What the operation met -- a run, the archive, a key's days, the
    /// vault's entries, a use of the recovery key: recorded with the run,
    /// signed where its record is, shown; never acknowledged, and stopping
    /// nothing by itself. Where two administrators confirm each other, they
    /// do so in the operation itself, never by an acknowledgement.
    Operational,
    /// No bearing on security, reliability or correctness: said as
    /// `note[<id>]`, never acknowledged.
    Information,
    /// An error at its line, never acknowledged.
    Refused,
}

impl Kind {
    /// As the catalogue's table names it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Held => "held until acknowledged",
            Self::Operational => "operational",
            Self::Information => "information",
            Self::Refused => "refused",
        }
    }
}

/// How severe one finding is (Q-617, roadmap M4.83): a property of the
/// finding, never of its entry -- the same entry is low on a laptop and
/// critical on a project's gateway -- weighed by the risk analysis from the
/// impact of its subject and the scale of what depends on it
/// (`atomos_config::risk::severity`). It changes neither a finding's [`Kind`] nor
/// whether it holds the build (decision 0154, Q-479): it orders what a person
/// mends first.
///
/// The one severity of atomos, in one order: worse is greater, so that the
/// worst of several findings is their `max()`. Its four steps are the
/// qualitative steps of CVSS v4.0 (FIRST, section "Qualitative Severity
/// Rating Scale") without its `None`, which no raised finding has; a
/// vulnerability's own rating, as its source says it, is mapped onto it by
/// one table (`atomos_scan::finding::Rating`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Little is at stake, for few.
    Low,
    /// Something is at stake for one machine's people, or little for many.
    Medium,
    /// Much is at stake, or something for many.
    High,
    /// Much is at stake for many.
    Critical,
}

impl Severity {
    /// Every step, least severe first.
    pub const ALL: [Self; 4] = [Self::Low, Self::Medium, Self::High, Self::Critical];

    /// The word a report and a summary say it with: CVSS's.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// Where a finding of an entry is first known (decision 0154): what a
/// command must have read before it can say that an acknowledgement of the
/// entry answers nothing. In the order a configuration meets them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Known {
    /// From what `validate` reads -- the configuration, its project's
    /// files, its vault and its records: `validate` raises it as `build`
    /// does, and both refuse an acknowledgement of it that nothing answers.
    Configuration,
    /// Only from the tree the build assembles -- what the image already
    /// holds: `build` refuses an acknowledgement of it that nothing answers,
    /// and `validate`, which assembles nothing, cannot.
    Tree,
    /// Only from the finished image held to what the advisory feeds say of
    /// it the day it is held to them -- the software-advisory step's
    /// (decision 0162): the step refuses an acknowledgement of it that
    /// nothing answers, and neither `validate` nor `build` nor the
    /// installer, which hold no finished image to any feed, can. Its findings are about the image
    /// the configuration describes, so a warning of it is held until
    /// acknowledged, and only the step runs again (Q-567).
    Image,
    /// Only on the machine's own hardware, by the installer: neither
    /// `validate` nor `build` can say whether it is raised.
    Hardware,
    /// Only by an operation beyond reading -- a build's run, the archive,
    /// a test, a scan, a publication: never about the desired state, never
    /// acknowledged.
    Operation,
}

/// One entry of the catalogue.
#[derive(Debug, PartialEq, Eq)]
pub struct Entry {
    /// What it is looked up and acknowledged by: lower case, words joined by
    /// hyphens, never reused. Its page is `docs/warnings/<id>.md`.
    pub id: &'static str,
    /// What it is about.
    pub category: Category,
    /// What it does.
    pub kind: Kind,
    /// Where its findings are first known.
    pub known: Known,
    /// What tells one of its findings from another on one machine, where it
    /// raises once for each such thing -- `pool`, `network`, `account`: then
    /// an acknowledgement names it as its `subject`, and answers that one
    /// alone. None where it raises once at most.
    pub subject: Option<&'static str>,
    /// What it says, in a few words: its page's title.
    pub title: &'static str,
    /// What a finding of it puts at stake on the machine it is raised on, by
    /// itself -- before the machine's exposure and its project's scale
    /// raise it ([`Severity`]): its own impact, after NIST SP 800-30 Rev. 1
    /// (Appendix H), the entry's producer's to give. Every entry held until
    /// acknowledged has one, and no other: what is not held is never
    /// weighed.
    pub impact: Option<Severity>,
    /// What to do about a finding of it, each text with the verdict it is
    /// said at and the source's state it is said of, where its check judges
    /// states: the runtime part of a check a running machine judges itself
    /// by (roadmap M7.18). Empty for a finding a command raises, whose page
    /// says it.
    pub remedies: &'static [Remedy],
}

/// A text of what to do about a finding: the verdict it is said at, and the
/// source's state it is said of where its check judges states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Remedy {
    /// The verdict it is said at: unknown for a source that could not be
    /// read.
    pub verdict: status::Verdict,
    /// The source's word for the state it is said of, where its check
    /// judges states.
    pub state: Option<&'static str>,
    /// What to do, in English: the text every surface says, translated
    /// where a surface is.
    pub text: &'static str,
}

impl Entry {
    /// What to do about a finding of it at `verdict`, its source in `state`
    /// where its check judges states: the one text said at that verdict
    /// and, where texts differ by state, of that state; none where it has
    /// none, and none rather than a guess where `state` is not given and
    /// two states of the verdict are mended apart.
    #[must_use]
    pub fn remedy(&self, verdict: status::Verdict, state: Option<&str>) -> Option<&'static str> {
        let mut found = self.remedies.iter().filter(|remedy| {
            remedy.verdict == verdict
                && (remedy.state.is_none() || state.is_none_or(|word| remedy.state == Some(word)))
        });
        let first = found.next()?;
        found.next().is_none().then_some(first.text)
    }

    /// The label it is said with, by its kind: `warning[<id>]` for what is
    /// held or met, `note[<id>]` for information, `error[<id>]` for a
    /// refusal.
    #[must_use]
    pub fn label(&self) -> String {
        let said = match self.kind {
            Kind::Held | Kind::Operational => "warning",
            Kind::Information => "note",
            Kind::Refused => "error",
        };
        format!("{said}[{}]", self.id)
    }
}

#[cfg(test)]
mod tests {
    use super::{Category, Entry, Kind, Known, Remedy, Severity};
    use crate::status::Verdict;

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Property (archreview-r12: one type, one order): worse is greater,
        /// so that the worst of any findings is their `max()` and the least
        /// severe their `min()` -- the order CVSS's steps are named in.
        #[test]
        fn the_worst_of_several_severities_is_their_greatest(
            steps in proptest::collection::vec(0..4_usize, 1..8),
        ) {
            let severities: Vec<Severity> = steps.iter().map(|step| Severity::ALL[*step]).collect();
            let worst = severities.iter().copied().max();
            let least = severities.iter().copied().min();
            let rank = |severity: Severity| Severity::ALL.iter().position(|step| *step == severity);
            proptest::prop_assert_eq!(worst.and_then(rank), steps.iter().copied().max());
            proptest::prop_assert_eq!(least.and_then(rank), steps.iter().copied().min());
        }
    }

    #[test]
    fn a_severity_is_said_in_cvss_s_words() {
        assert_eq!(
            Severity::ALL.map(|severity| severity.to_string()),
            ["low", "medium", "high", "critical"]
        );
        assert!(Severity::Low < Severity::Critical);
    }

    #[test]
    fn an_entry_is_labelled_by_its_kind_and_nothing_else() {
        // Requirement: a diagnostic is said with the label of its entry's
        // kind (roadmap M3.114, decision 0154): a held or met finding a
        // warning, information a note, a refusal an error. Technique:
        // equivalence partitioning, one entry of each kind. Oracle: the
        // decision's table.
        let of = |kind: Kind| Entry {
            id: "some-finding",
            category: Category::Security,
            kind,
            known: Known::Configuration,
            subject: None,
            title: "A finding",
            impact: None,
            remedies: &[],
        };
        assert_eq!(
            [
                Kind::Held,
                Kind::Operational,
                Kind::Information,
                Kind::Refused
            ]
            .map(|kind| of(kind).label()),
            [
                "warning[some-finding]",
                "warning[some-finding]",
                "note[some-finding]",
                "error[some-finding]"
            ]
        );
    }

    /// Verifies: REQ-STATUS-11. Technique: partition. Oracle: specification.
    ///
    /// What to do is the one text said at the verdict -- of the state the
    /// source was read in, where texts differ by state -- and none where
    /// the entry says none at that verdict, or where two states of it are
    /// mended apart and the state is not given: never a guess.
    #[test]
    fn what_to_do_is_the_one_text_of_the_verdict_and_the_state() {
        static REMEDIES: [Remedy; 4] = [
            Remedy {
                verdict: Verdict::Unknown,
                state: None,
                text: "read it",
            },
            Remedy {
                verdict: Verdict::Warning,
                state: None,
                text: "make room",
            },
            Remedy {
                verdict: Verdict::Fault,
                state: Some("FAULTED"),
                text: "replace the disk",
            },
            Remedy {
                verdict: Verdict::Fault,
                state: Some("SUSPENDED"),
                text: "clear the errors",
            },
        ];
        let entry = Entry {
            id: "pool-health",
            category: Category::Reliability,
            kind: Kind::Operational,
            known: Known::Operation,
            subject: Some("pool"),
            title: "A pool's health",
            impact: None,
            remedies: &REMEDIES,
        };
        assert_eq!(entry.remedy(Verdict::Unknown, None), Some("read it"));
        assert_eq!(
            entry.remedy(Verdict::Warning, Some("DEGRADED")),
            Some("make room")
        );
        assert_eq!(
            entry.remedy(Verdict::Fault, Some("FAULTED")),
            Some("replace the disk")
        );
        assert_eq!(
            entry.remedy(Verdict::Fault, Some("SUSPENDED")),
            Some("clear the errors")
        );
        assert_eq!(entry.remedy(Verdict::Fault, None), None);
        assert_eq!(entry.remedy(Verdict::Fine, None), None);
    }
}
