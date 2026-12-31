// SPDX-License-Identifier: MIT OR Apache-2.0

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
//! `warnings` module, where the configuration's findings are raised,
//! [`fitness`]'s, the findings of a machine's hardware that the hardware's
//! rules and the configuration's catalogue both name, and [`runtime`]'s,
//! the checks a running machine judges itself by (roadmap M7.18): one
//! catalogue, one type, one space of identifiers.
//!
//! An entry a running program says in the journal carries its identifier
//! there, `MESSAGE_ID` ([`journal`]): the messages of `atomos-journal`'s
//! catalogue are entries of this type too, so that no second type declares
//! a kind, a title or a remedy (decision 0256 §2, amended 2026-12-29).
//!
//! Beside them, [`status`]: the verdicts and the categories a machine's
//! status is said in (decision 0302), and the one table each verdict is
//! said and shown by, which [`Severity::verdict`] maps a finding's severity
//! onto where its entry declares no verdict.

#![forbid(unsafe_code)]

pub mod fitness;
pub mod journal;
pub mod page;
pub mod runtime;
pub mod status;

use std::fmt;

/// What a finding is about. A message a running program logs in the
/// journal ([`journal::Logged`]) is filed under one too, by what it is
/// about: its program's own run, or the machine's security, its
/// reliability, its hardware's fitness or a test of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Category {
    /// The machine is less safe than it could be, or than it looks -- and,
    /// in the journal, what guards it: a login, a caller or an update
    /// refused, a secret given, a key agreed.
    Security,
    /// The machine or its data survives less than it could: a fault, a
    /// lost disk, a lost site -- and, in the journal, a program that failed
    /// or could not keep what it holds.
    Reliability,
    /// The configuration says something it likely does not mean, or that the
    /// machine cannot keep.
    Sense,
    /// What the configuration says and nothing builds yet.
    Unbuilt,
    /// The run of a command or of a running program: what it met on the
    /// machine it ran on, or did on its own -- a command's archive, its
    /// cache, the files beside the configuration; a program's start, its
    /// end, the words it was started with and the work it did -- where that
    /// is neither the machine's security nor its reliability. A message of
    /// the journal that is no finding ([`Kind::Information`]) is of the run.
    Build,
    /// A machine's hardware below what its image recommends: raised where
    /// the hardware is known -- by the installer, by `atomos doctor` and on
    /// the machine before an update -- never by a build, which knows no
    /// machine's hardware and so never says an acknowledgement of one
    /// answers nothing; refused by the installer until acknowledged
    /// (decision 0099).
    Hardware,
    /// What a test could not show -- and, in the journal, what a test of
    /// the hardware measured on the machine.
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
    /// nothing by itself. Where an administrator confirms an event, they do
    /// so in the event's own record, signed, never by an acknowledgement.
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

    /// The word a finding of it is said with, its label's first: `warning`
    /// for what is held or met, `note` for information, `error` for a
    /// refusal -- the words of SARIF's levels too, which a finding is
    /// written with for code scanning (decision 0281, R9).
    #[must_use]
    pub fn said(self) -> &'static str {
        match self {
            Self::Held | Self::Operational => "warning",
            Self::Information => "note",
            Self::Refused => "error",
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

    /// The word a report and a summary say it with: CVSS's. Beside a
    /// [`status::Verdict`] it is said labelled, "severity: high", never as a
    /// bare word a person could read as a step of the verdicts' scale
    /// (CONTRIBUTING §6b, "One scale of how something stands").
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// The verdict a finding takes whose entry declares a severity and no
    /// verdict of its own (the coordinator's ruling C9-b, 2026-12-27): a
    /// critical one is a fault, to be acted on now; a high one a warning,
    /// within days; a medium and a low one a notice, which asks nothing of
    /// anyone -- so that only a high and a critical finding reach the
    /// alarms the plane sends by default (Q-474). An entry that declares its
    /// verdict at each bound, as every runtime entry does, keeps it. Worse
    /// is never better: a more severe finding never takes a better verdict.
    #[must_use]
    pub fn verdict(self) -> status::Verdict {
        match self {
            Self::Low | Self::Medium => status::Verdict::Notice,
            Self::High => status::Verdict::Warning,
            Self::Critical => status::Verdict::Fault,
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
    /// hyphens, never reused -- an entry no longer raised keeps its page,
    /// which says so. Its page is `docs/warnings/<id>.md`, and a runtime
    /// entry's, one with a check, `docs/warnings/runtime/<id>.md`; in the
    /// manual, `reference/warnings/<id>.md` ([`page`]).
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
    /// What it says of itself beside these facts: written for a finding a
    /// command raises, its check's for a check a running machine judges
    /// itself by ([`runtime`]), what a running program's message means
    /// ([`journal::Logged`]), or none of atomos's for another's message
    /// systemd's catalogue explains.
    pub explanation: Explanation,
    /// Its identifier in the journal, `MESSAGE_ID`, where a running
    /// program says it there ([`journal::MessageId`]): the one place an
    /// entry of the journal gets one. None for an entry the journal never
    /// carries.
    pub message_id: Option<journal::MessageId>,
}

impl Entry {
    /// The label it is said with, by its kind: `warning[<id>]` for what is
    /// held or met, `note[<id>]` for information, `error[<id>]` for a
    /// refusal.
    #[must_use]
    pub fn label(&self) -> String {
        format!("{}[{}]", self.kind.said(), self.id)
    }

    /// Its runtime part, where it is a check a running machine judges
    /// itself by: what it judges, by what rule, what it means and what to
    /// do. None for a finding a command raises.
    #[must_use]
    pub fn check(&self) -> Option<&'static runtime::Check> {
        match self.explanation {
            Explanation::Check(check) => Some(check),
            Explanation::Written(_) | Explanation::Logged(_) | Explanation::Foreign => None,
        }
    }

    /// What the catalogue says of it as a message a running program logs:
    /// what it means and what to do. None for a check, whose
    /// [`Entry::check`] says it, for a finding a command raises, whose page
    /// does, and for another's message.
    #[must_use]
    pub fn logged(&self) -> Option<&'static journal::Logged> {
        match self.explanation {
            Explanation::Logged(logged) => Some(logged),
            Explanation::Written(_) | Explanation::Check(_) | Explanation::Foreign => None,
        }
    }
}

/// What an entry's page says beside its facts, in the sections every page
/// has (archreview-r26 P-13, after rustc's index of its error codes and
/// clippy's pages of its lints): what a finding of it says, why it
/// matters, an example and what to do -- the one text [`page`] writes into
/// the repository's pages and the manual's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Explanation {
    /// Written for a finding a command raises.
    Written(&'static Written),
    /// A check's: a running machine's own judgement says what it reads and
    /// what a finding of it means, its rule how it is judged and what to do
    /// at each verdict, and its vectors are its example.
    Check(&'static runtime::Check),
    /// A running program's message, where no check says it: its line in
    /// systemd's catalogue and the journal's page.
    Logged(&'static journal::Logged),
    /// Another's message atomos reads -- systemd's own: no text of atomos's,
    /// as systemd's catalogue, which every image carries, explains it.
    Foreign,
}

/// The text written for a finding a command raises: each a section of its
/// page, in Markdown. A link names a page of the repository as
/// `docs/warnings/` reaches it -- another entry's `<id>.md`, a decision
/// `../decisions/<file>`, the catalogue's own `README.md#<section>` --
/// which [`page`] writes as the place a page is read from reaches it.
#[derive(Debug, PartialEq, Eq)]
pub struct Written {
    /// What a finding of it says, and where and when it is raised.
    pub says: &'static str,
    /// Why it matters: why it is held, said or refused.
    pub matters: &'static str,
    /// A run that raises it, shown as the run says it: none where no
    /// command that reads only files raises it.
    pub example: Option<&'static Example>,
    /// What to do about it: what to write instead, or how to mend what it
    /// met -- and, for a held finding, how to acknowledge it where it is
    /// right anyway.
    pub remedy: &'static str,
}

/// A run that raises a finding: `atomos validate` of a configuration of
/// the repository, and what it says, as the documentation's transcripts
/// show a run -- `[..]` for a field that differs from run to run, `...` on
/// a line of its own for the lines left out -- and the
/// check of the documentation's transcripts runs it and holds it to what
/// the page shows (CONTRIBUTING §8).
#[derive(Debug, PartialEq, Eq)]
pub struct Example {
    /// What it shows, in a sentence.
    pub shows: &'static str,
    /// The configuration validated, from the repository's root: a file of
    /// `docs/listings/` or of an example project, `examples/`.
    pub listing: &'static str,
    /// What the run says, every line after the command's, the transcript's
    /// first line its status: `? failed` where it fails.
    pub said: &'static str,
}

#[cfg(test)]
mod tests {
    use super::{Category, Entry, Explanation, Kind, Known, Severity, Written};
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

    /// Verifies: REQ-STATUS-23. Technique: exhaustive. Oracle: specification
    /// (the coordinator's ruling C9-b of 2026-12-27).
    ///
    /// Every severity takes one verdict, as the ruling maps it, and the map
    /// is monotone: of any two severities the worse never takes the better
    /// verdict.
    #[test]
    fn a_severity_takes_the_verdict_of_the_ruling_and_worse_is_never_better() {
        assert_eq!(
            Severity::ALL.map(Severity::verdict),
            [
                Verdict::Notice,
                Verdict::Notice,
                Verdict::Warning,
                Verdict::Fault
            ]
        );
        for one in Severity::ALL {
            for other in Severity::ALL.into_iter().filter(|other| *other >= one) {
                assert!(other.verdict() >= one.verdict(), "{one} and {other}");
            }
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
            explanation: Explanation::Written(&Written {
                says: "It says something.",
                matters: "It matters.",
                example: None,
                remedy: "Mend it.",
            }),
            message_id: None,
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
}
