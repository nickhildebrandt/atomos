// SPDX-License-Identifier: Apache-2.0

//! The catalogue of findings (CONTRIBUTING §6a, the owner's rule of
//! 2026-10-18; [decision 0154](../../../../docs/decisions/0154-one-taxonomy-of-findings.md)):
//! every finding an atomos command raises, by an identifier, in a category,
//! of one [`Kind`], with the text of its page -- what a finding of it says,
//! why it matters and what to do -- which `atomos_catalogue::page` writes
//! under `docs/warnings/` and into the manual.
//!
//! A finding is raised as one of these entries and nothing else -- a
//! [`Warning`] cannot be made without one -- and said with its identifier,
//! `warning[clients-not-isolated]: ...`, so that a person can look it
//! up. Its kind decides everything else (decision 0154):
//!
//! - [`Kind::Held`]: about the configuration's described desired state --
//!   every security, reliability or correctness finding about it -- and the
//!   command stops until the configuration acknowledges it with a reason
//!   ([`Acknowledgement`](crate::schema::acknowledge::Acknowledgement),
//!   Q-225), bound to its subject where the entry raises once per subject.
//!   One held entry is raised as said alone where its facts hold nothing
//!   ([`Warning::said_alone`]): `unbuilt-tpm-staging` on the passphrase's
//!   and the hypervisor's ways, which no installer takes either (the
//!   coordinator's ruling of 2026-12-28 on devicekeypassphrase).
//! - [`Kind::Operational`]: what the operation met -- one build's archive
//!   answer, a key's validity, a use of the recovery key, a test that did not
//!   run. Recorded with the run and shown, never acknowledged: an
//!   acknowledgement is for the described desired state alone (the owner,
//!   2026-12-20).
//! - [`Kind::Information`]: what has no bearing on security, reliability or
//!   correctness, said as `note[<id>]`.
//! - [`Kind::Refused`]: an error at its line, never acknowledged.

use std::fmt;

use atomos_catalogue::{Entry, Kind, Known, Severity};

pub use assessment::*;
pub use hardware::*;
pub use reliability::*;
pub use run::*;
pub use security::*;
pub use sense::*;
pub use unbuilt::*;

/// The domain of the digest a finding's facts are named by
/// ([`Warning::digest`]): what kind of name it is, the framing's first field.
const FACTS_DOMAIN: &str = "atomos finding facts";

/// One finding raised: its entry, what it says this time, the setting that
/// raised it where it is one, and its subject where its entry has one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Warning {
    /// The entry it is.
    pub entry: &'static Entry,
    /// What it says, about what.
    pub text: String,
    /// The field that raised it, and where it was written.
    pub at: Option<(String, crate::error::Location)>,
    /// Which of its entry's subjects it is about: the pool's name, the
    /// network's -- as [`Entry::subject`] says.
    pub subject: Option<String>,
    /// How severe it is, where the risk analysis weighed it
    /// ([`crate::risk::judged`]): every finding about a configuration is, and
    /// what an operation met is not.
    pub severity: Option<Severity>,
    /// The facts it is raised for, as its producer names them apart from
    /// what it says ([`Warning::held`]): what its digest binds
    /// ([`Warning::digest`]). None where it is acknowledged for no facts --
    /// a finding not held, or the hardware's.
    pub facts: Option<Box<str>>,
    /// Whether a held entry's finding is said alone, holding nothing
    /// ([`Warning::said_alone`]): false for every other finding.
    pub said_alone: bool,
}

impl Warning {
    /// A finding of `entry`, saying `text`: of an entry that is not held, or
    /// of the hardware's, acknowledged for no facts. A held finding of the
    /// configuration names its facts ([`Warning::held`]).
    #[must_use]
    pub fn new(entry: &'static Entry, text: impl Into<String>) -> Self {
        debug_assert!(
            entry.kind != Kind::Held || entry.known == Known::Hardware,
            "{} is held: raised with its facts, by Warning::held",
            entry.id
        );
        Self {
            entry,
            text: text.into(),
            at: None,
            subject: None,
            severity: None,
            facts: None,
            said_alone: false,
        }
    }

    /// A finding of `entry`, a held entry, saying `text` and holding
    /// nothing: said by every command as the entry's finding, acknowledged
    /// by nothing -- an acknowledgement of it is refused -- and stopping no
    /// command ([`Warning::holds`]). Where the entry's own facts hold
    /// elsewhere and not here -- `unbuilt-tpm-staging` holds the build of a
    /// machine its TPM opens, which would stop at every start, and is said
    /// alone for one whose passphrase or hypervisor opens it, which no
    /// installer takes either until 06-setupseals (the coordinator's ruling
    /// of 2026-12-28 on devicekeypassphrase).
    #[must_use]
    pub fn said_alone(entry: &'static Entry, text: impl Into<String>) -> Self {
        debug_assert!(entry.kind == Kind::Held, "{} is not held", entry.id);
        Self {
            entry,
            text: text.into(),
            at: None,
            subject: None,
            severity: None,
            facts: None,
            said_alone: true,
        }
    }

    /// Whether it holds the command until the configuration acknowledges
    /// it: a held entry's finding, but one said alone.
    #[must_use]
    pub fn holds(&self) -> bool {
        self.entry.kind == Kind::Held && !self.said_alone
    }

    /// A held finding of `entry`, raised for `facts` and saying `text`: its
    /// producer names what it is raised for -- the ports, the setting, the
    /// accounts -- in words of its own, apart from what it says, so that
    /// rewording a finding, or a line added above it, lapses no
    /// acknowledgement and a change of the facts lapses every one
    /// ([`Warning::digest`], evening item 3.4 (a)).
    #[must_use]
    pub fn held(entry: &'static Entry, facts: impl Into<String>, text: impl Into<String>) -> Self {
        debug_assert!(entry.kind == Kind::Held, "{} is not held", entry.id);
        Self {
            entry,
            text: text.into(),
            at: None,
            subject: None,
            severity: None,
            facts: Some(facts.into().into_boxed_str()),
            said_alone: false,
        }
    }

    /// The same, raised by `field` where it was written.
    #[must_use]
    pub fn at(self, field: impl Into<String>, location: crate::error::Location) -> Self {
        Self {
            at: Some((field.into(), location)),
            ..self
        }
    }

    /// The same, raised at a line of the file of the project `project`,
    /// which every machine of it answers to: its facts name the project, so
    /// that an acknowledgement copied with a project's file -- an example's
    /// -- into another project answers nothing there, and the finding holds
    /// it again (the coordinator, fix round 1 of keyrefusal, 2026-12-26).
    /// Nothing for a finding with no facts.
    #[must_use]
    pub fn in_the_project(self, project: &str) -> Self {
        Self {
            facts: self
                .facts
                .map(|facts| format!("{facts}; project: {project}").into_boxed_str()),
            ..self
        }
    }

    /// The same, about `subject`.
    #[must_use]
    pub fn of(self, subject: impl Into<String>) -> Self {
        Self {
            subject: Some(subject.into()),
            ..self
        }
    }

    /// The same, of `severity`: what the risk analysis weighed it as.
    #[must_use]
    pub fn weighed(self, severity: Severity) -> Self {
        Self {
            severity: Some(severity),
            ..self
        }
    }

    /// Its identifier.
    #[must_use]
    pub fn id(&self) -> &'static str {
        self.entry.id
    }

    /// The digest of its facts, where its producer named them
    /// ([`Warning::held`]): the finding named by its parts -- its identifier,
    /// its subject and its facts -- in the one framing every such name takes
    /// ([`atomos_cryptography::digest::framed`], §13), in lower-case
    /// hexadecimal. An acknowledgement of it names the digest and answers
    /// these facts alone
    /// ([`crate::schema::acknowledge::Acknowledgement::lapse`]). None for a
    /// finding acknowledged for no facts: one not held, or the hardware's.
    #[must_use]
    pub fn digest(&self) -> Option<String> {
        let facts = self.facts.as_deref()?;
        Some(atomos_hexadecimal::encode(
            atomos_cryptography::digest::framed(
                FACTS_DOMAIN,
                &[
                    self.id().as_bytes(),
                    self.subject.as_deref().unwrap_or_default().as_bytes(),
                    facts.as_bytes(),
                ],
            ),
        ))
    }

    /// The item of an `acknowledge:` list that answers it, for the reason
    /// `because` and, where given, until the last day `expires`, one field
    /// a line: its identifier opening the item (`- `), then its subject
    /// where it has one, the digest of its facts where it has them
    /// ([`Warning::digest`]), the reason and the last day, each indented
    /// beneath it and each value written so that it reads back as given,
    /// a digest and a day plain. The hardware's finding has no facts: the
    /// installer's record keeps its reason alone, and a digest there is
    /// refused. The one text an acknowledgement of a finding is written as
    /// -- what the refusal of it says to copy ([`Stopped`]), what the
    /// hardware's refusal says (`atomos doctor`), and what every test that
    /// acknowledges a finding it raised writes -- so that a change of its
    /// facts changes the acknowledgement with them.
    #[must_use]
    pub fn acknowledgement_item(&self, because: &str, expires: Option<&str>) -> String {
        item_written(
            self.id(),
            (self.subject.as_deref(), self.digest().as_deref()),
            because,
            expires,
        )
    }
}

/// The one text of an acknowledgement's item ([`Warning::acknowledgement_item`]):
/// its `warning`, and beneath it its `subject` and `digest` where it has
/// them, its reason and its last day, each value as [`acknowledged_value`]
/// writes it.
fn item_written(
    id: &str,
    (subject, digest): (Option<&str>, Option<&str>),
    because: &str,
    expires: Option<&str>,
) -> String {
    let line = |key: &str, value: &str| format!("  {key}: {}\n", acknowledged_value(value));
    [
        format!("- warning: {id}\n"),
        subject.map_or_default(|subject| line("subject", subject)),
        digest.map_or_default(|digest| line("digest", digest)),
        line("because", because),
        expires.map_or_default(|expires| line("expires", expires)),
    ]
    .concat()
}

/// `written`, an acknowledgement a file writes, as its item is written
/// ([`item_written`]): what a block that takes the place of its list writes
/// of it again.
fn acknowledgement_written(written: &crate::schema::acknowledge::Acknowledgement) -> String {
    item_written(
        &written.warning.value,
        (
            written
                .subject
                .as_ref()
                .map(|subject| subject.value.as_str()),
            written.digest.as_ref().map(|digest| digest.value.as_str()),
        ),
        &written.because.value,
        written
            .expires
            .as_ref()
            .map(|expires| expires.value.as_str()),
    )
}

/// `value` as an acknowledgement's line writes it. A digest and a day, the
/// forms atomos makes -- digits first, then digits, letters and dashes --
/// plain wherever atomos's reader reads them as text, as every file and
/// page writes them: the configuration's editor quotes every text a digit
/// begins, in case another reader takes it for a number. Anything else as
/// that editor writes text ([`atomos_yaml_edit::one_line`]).
fn acknowledged_value(value: &str) -> String {
    let formed = value.starts_with(|character: char| character.is_ascii_digit())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        && atomos_yaml::resolution(value) == atomos_yaml::Resolution::Text;
    if formed {
        value.to_owned()
    } else {
        atomos_yaml_edit::one_line(value)
    }
}

/// The entries of one module, each declared once: its constant, with the
/// text of its page, and its line in the module's list, `$list`, which
/// [`catalogue`] reads. A held entry names its own impact beside its kind --
/// `Held(High)` -- and no other entry does ([`Entry::impact`]). Its
/// identifier is a literal, or the constant of a crate the configuration
/// reaches where a program that does not reach it names the entry too: one
/// definition both read (CONTRIBUTING §5d rule 28). Its text is three
/// sections in Markdown, each required, as [`atomos_catalogue::Written`]
/// says them -- `says`, `matters` and `remedy` -- with an example between
/// the last two where a run of `atomos validate` raises it: `example: {
/// shows, listing, said }`, what it shows, the file of `docs/` it runs on
/// and what the run says, which the documentation's check runs
/// (`atomos-cli`'s `tests/documented.rs`). An entry a crate beneath the
/// configuration raises by its `&'static Entry` -- a fitness rule of the
/// hardware's, which cannot reach this crate -- is declared in the
/// catalogue's leaf, with its text, and listed in its module's list after
/// the others, `=> beneath: [..];`, led by `=>`, which no entry begins
/// with: one declaration, in this catalogue all the same.
macro_rules! entries {
    (@impact) => { None };
    (@impact $impact:ident) => { Some(::atomos_catalogue::Severity::$impact) };
    (@example) => { None };
    (@example $shows:literal, $listing:literal, $said:literal) => {
        Some(&::atomos_catalogue::Example { shows: $shows, listing: $listing, said: $said })
    };
    (
        $list:ident;
        $(
            $(#[$doc:meta])*
            $name:ident = $id:expr, $category:ident, $kind:ident $(($impact:ident))?, $known:ident, $subject:expr,
                $title:literal,
                says: $says:literal,
                matters: $matters:literal,
                $(example: { shows: $shows:literal, listing: $listing:literal, said: $said:literal $(,)? },)?
                remedy: $remedy:literal;
        )+
        $(=> beneath: [$($beneath:path),+ $(,)?];)?
    ) => {
        $(
            $(#[$doc])*
            pub static $name: ::atomos_catalogue::Entry = ::atomos_catalogue::Entry {
                id: $id,
                category: ::atomos_catalogue::Category::$category,
                kind: ::atomos_catalogue::Kind::$kind,
                known: ::atomos_catalogue::Known::$known,
                subject: $subject,
                title: $title,
                impact: entries!(@impact $($impact)?),
                explanation: ::atomos_catalogue::Explanation::Written(&::atomos_catalogue::Written {
                    says: $says,
                    matters: $matters,
                    example: entries!(@example $($shows, $listing, $said)?),
                    remedy: $remedy,
                }),
                message_id: None,
            };
        )+

        /// Every entry of the module, in the order of their pages: those
        /// declared here, then those declared beneath.
        pub(super) static $list: &[&::atomos_catalogue::Entry] =
            &[$(&$name),+ $($(, &$beneath)+)?];
    };
}

mod assessment;
mod hardware;
mod reliability;
mod run;
mod security;
mod sense;
mod unbuilt;

/// Every entry of the findings commands raise, in the order of their pages:
/// security first, then reliability, the configuration's sense, what is not
/// built yet, the run, the hardware, and what a test or a scan could not
/// show.
pub fn catalogue() -> impl Iterator<Item = &'static Entry> {
    [
        security::SECURITY,
        reliability::RELIABILITY,
        sense::SENSE,
        unbuilt::UNBUILT,
        run::RUN,
        hardware::HARDWARE,
        assessment::ASSESSMENT,
    ]
    .into_iter()
    .flatten()
    .copied()
}

/// A finding as a command says it: with the reason the configuration
/// acknowledged it with, where it did, and why an acknowledgement that names
/// it answers it no more, where one lapsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Said {
    /// The finding.
    pub warning: Warning,
    /// The configuration's reason, where an acknowledgement answers it
    /// (Q-225).
    pub because: Option<String>,
    /// The acknowledgement that names it and answers it no more, and why:
    /// its facts changed, or its last day passed.
    pub lapsed: Option<Lapsed>,
}

/// Whether `warning` is raised at a line of the project's file: at a value a
/// machine of a project takes from it ([`crate::project::FromTheProject`]).
#[must_use]
pub fn of_the_project(config: &crate::schema::Config, warning: &Warning) -> bool {
    raised_in_the_project(&config.from_the_project, warning)
}

/// Whether `warning` is raised at a place of the project's file, of a
/// machine that takes `from_the_project` from it: at one of those values,
/// or within one, as [`crate::schema::Config::written_in_the_project`]
/// reads a place.
#[must_use]
pub fn raised_in_the_project(
    from_the_project: &[crate::project::FromTheProject],
    warning: &Warning,
) -> bool {
    warning.at.as_ref().is_some_and(|(field, location)| {
        crate::schema::written_in_the_project(from_the_project, field, *location).is_some()
    })
}

/// Whether `acknowledged` names `warning`: its identifier, and its subject
/// where it has one -- never another subject's finding of the same entry
/// (decision 0154) -- whether or not it has lapsed.
fn answers(acknowledged: &crate::schema::acknowledge::Acknowledgement, warning: &Warning) -> bool {
    acknowledged.names(warning.id(), warning.subject.as_deref())
}

/// The acknowledgement that names `warning`: the machine's own, or --
/// where it is raised at a line of the project's file -- the project's;
/// none for a finding that is not held. The release document says who
/// signed it and until when (decision 0314, REQ-DOCUMENT-23).
#[must_use]
pub fn acknowledgement<'a>(
    config: &'a crate::schema::Config,
    warning: &Warning,
) -> Option<&'a crate::schema::acknowledge::Acknowledgement> {
    if !warning.holds() {
        return None;
    }
    let answering = |acknowledge: &'a [crate::schema::acknowledge::Acknowledgement]| {
        acknowledge
            .iter()
            .find(|acknowledged| answers(acknowledged, warning))
    };
    answering(&config.acknowledge).or_else(|| {
        of_the_project(config, warning)
            .then(|| answering(&config.project_acknowledge))
            .flatten()
    })
}

/// `acknowledged`, which answers no finding raised: the one way
/// `acknowledged-but-not-raised` is said, by every command that knows.
#[must_use]
pub fn not_raised(acknowledged: &crate::schema::acknowledge::Acknowledgement) -> Warning {
    answering_nothing(
        acknowledged,
        format!(
            "{} is acknowledged (acknowledge, line {}), and nothing raises it: take the \
             acknowledgement out",
            named(acknowledged),
            acknowledged.warning.defined.line()
        ),
    )
}

/// `acknowledged`, which names a finding said without holding the build
/// ([`Warning::said_alone`]): `acknowledged-but-not-raised` as well, as it
/// answers nothing, in words of its own.
fn holds_nothing(acknowledged: &crate::schema::acknowledge::Acknowledgement) -> Warning {
    answering_nothing(
        acknowledged,
        format!(
            "{} is acknowledged (acknowledge, line {}), and here it is said without holding the \
             build, so the acknowledgement answers nothing -- and would silence it unread the \
             day it holds the build again: take the acknowledgement out",
            named(acknowledged),
            acknowledged.warning.defined.line()
        ),
    )
}

/// `acknowledged`, refused as answering nothing, in the words `text`:
/// `acknowledged-but-not-raised`, raised at the acknowledgement's place
/// ([`answering_nothing_at`]) -- the one way each refusal of an
/// acknowledgement is made, so that the block that takes the place of its
/// list knows it by the same entry and place ([`Stopped::written_again`]).
fn answering_nothing(
    acknowledged: &crate::schema::acknowledge::Acknowledgement,
    text: String,
) -> Warning {
    let (field, at) = answering_nothing_at(acknowledged);
    Warning::new(&ACKNOWLEDGED_BUT_NOT_RAISED, text).at(field, at)
}

/// Where a refusal of `acknowledged` as answering nothing is raised: at its
/// `warning:`.
fn answering_nothing_at(
    acknowledged: &crate::schema::acknowledge::Acknowledgement,
) -> (String, crate::error::Location) {
    (
        "acknowledge.warning".to_owned(),
        crate::schema::at(&acknowledged.warning),
    )
}

/// An acknowledgement's identifier and subject, as a person reads them.
fn named(acknowledged: &crate::schema::acknowledge::Acknowledgement) -> String {
    match &acknowledged.subject {
        Some(subject) => format!("{:?} of {:?}", acknowledged.warning.value, subject.value),
        None => format!("{:?}", acknowledged.warning.value),
    }
}

/// The findings `raised`, each with the reason the configuration
/// acknowledged it with, if it did -- the machine's file, or the project's
/// for what is raised at its lines -- and, where `raised` is every finding
/// known by `read` (decision 0154), each acknowledgement of the machine's
/// that nothing answered, refused as a finding of its own: a reason that
/// answers nothing would silence the finding unread the day the
/// configuration raises it again. Of an entry known only later than `read`
/// -- what only the build's tree or the hardware shows -- an acknowledgement
/// is left to the command that knows: `validate` and `build` refuse one
/// path, what each can know. `read` is None where `raised` is not every
/// finding of a command. The project's are answered by all its machines
/// together ([`unanswered_by_the_project`]).
#[must_use]
pub fn said(
    config: &crate::schema::Config,
    raised: Vec<Warning>,
    read: Option<Known>,
) -> Vec<Said> {
    said_where(config, raised, |id| {
        read.is_some_and(|read| knowable(id, read))
    })
}

/// The findings `raised` by the software-advisory step, each with the
/// reason the machine's file acknowledged it with, if it did, and each
/// acknowledgement of the machine's of a finding only the step knows
/// ([`Known::Image`]) that nothing answered, refused as a finding of its
/// own -- of what the step raises alone, never of the configuration's or
/// the tree's, which `validate` and `build` answer (decision 0162: the step
/// runs again by itself, and reads the configuration only for its
/// acknowledgements and its risk). Refused only where the step held
/// `every` image whole to today's feeds: a run that assessed less, or
/// reproduced an earlier report, cannot say that nothing raises a finding,
/// and keeps the acknowledgement ([`unanswered_of_the_image`] counts them).
#[must_use]
pub fn said_of_the_image(
    config: &crate::schema::Config,
    raised: Vec<Warning>,
    every: bool,
) -> Vec<Said> {
    said_where(config, raised, |id| {
        every && entry(id).is_some_and(|entry| entry.known == Known::Image)
    })
}

/// How many of the machine's acknowledgements of the finished image's
/// findings ([`Known::Image`]) nothing of `raised` answers.
#[must_use]
pub fn unanswered_of_the_image(config: &crate::schema::Config, raised: &[Warning]) -> usize {
    config
        .acknowledge
        .iter()
        .filter(|acknowledged| {
            entry(&acknowledged.warning.value).is_some_and(|entry| entry.known == Known::Image)
                && !raised.iter().any(|warning| answers(acknowledged, warning))
        })
        .count()
}

/// [`said`], each acknowledgement nothing answered refused where `answerable`
/// says the command knows every finding of its identifier.
fn said_where(
    config: &crate::schema::Config,
    raised: Vec<Warning>,
    answerable: impl Fn(&str) -> bool,
) -> Vec<Said> {
    // An acknowledgement answers a finding that holds the build; one of a
    // finding said alone answers nothing, and would silence it unread the
    // day it holds again.
    let unanswered: Vec<Warning> = config
        .acknowledge
        .iter()
        .filter(|acknowledged| {
            !raised
                .iter()
                .any(|warning| warning.holds() && answers(acknowledged, warning))
                && answerable(&acknowledged.warning.value)
        })
        .map(|acknowledged| {
            if raised.iter().any(|warning| answers(acknowledged, warning)) {
                holds_nothing(acknowledged)
            } else {
                not_raised(acknowledged)
            }
        })
        .collect();
    let today = atomos_vault::administrator::Day::today();
    raised
        .into_iter()
        .chain(unanswered)
        .map(|warning| {
            let named = acknowledgement(config, &warning);
            let lapsed = named.and_then(|acknowledged| lapsed(acknowledged, &warning, today));
            Said {
                because: named
                    .filter(|_| lapsed.is_none())
                    .map(|acknowledged| acknowledged.because.value.clone()),
                lapsed,
                warning,
            }
        })
        .collect()
}

/// How many days at the most an acknowledgement of a declared
/// cryptographic exception answers it for: a year, after which the
/// exception is reviewed again or the build refuses it (Q-412).
pub const EXCEPTION_REVIEWED_WITHIN: i64 = 365;

/// `acknowledged`, where it answers `warning` no more on `today`, and why:
/// as every acknowledgement lapses
/// ([`crate::schema::acknowledge::Acknowledgement::lapse`]), and, for a
/// finding answered only for a while ([`bounded`]), without a last day
/// within [`EXCEPTION_REVIEWED_WITHIN`] days.
fn lapsed(
    acknowledged: &crate::schema::acknowledge::Acknowledgement,
    warning: &Warning,
    today: atomos_vault::administrator::Day,
) -> Option<Lapsed> {
    acknowledged
        .lapse(warning.digest().as_deref(), today)
        .or_else(|| {
            bounded(warning.entry)
                .then(|| acknowledged.reviewed(today, EXCEPTION_REVIEWED_WITHIN))
                .flatten()
        })
        .map(|why| Lapsed {
            why,
            written: acknowledged.clone(),
        })
}

/// A finding a project's acknowledgement may answer: its identifier and
/// its subject.
pub type Answered = (&'static str, Option<String>);

/// The findings of `raised` the project's acknowledgements answer: each
/// raised at a line of the project's file, which a machine of it may
/// acknowledge too.
#[must_use]
pub fn answered_by_the_project<'a>(
    config: &crate::schema::Config,
    raised: impl IntoIterator<Item = &'a Warning>,
) -> std::collections::BTreeSet<Answered> {
    raised
        .into_iter()
        .filter(|warning| warning.entry.kind == Kind::Held && of_the_project(config, warning))
        .filter(|warning| {
            config
                .project_acknowledge
                .iter()
                .any(|acknowledged| answers(acknowledged, warning))
        })
        .map(|warning| (warning.id(), warning.subject.clone()))
        .collect()
}

/// The findings `raised` at the project's own lines that no machine
/// assembles -- its workloads' and their entries' (roadmap M5.87) -- each
/// with the reason of the project's acknowledgement that answers it, and
/// those answered, for [`unanswered_by_the_project`] beside its machines'.
#[must_use]
pub fn said_of_the_project(
    acknowledge: &[crate::schema::acknowledge::Acknowledgement],
    raised: Vec<Warning>,
) -> (Vec<Said>, std::collections::BTreeSet<Answered>) {
    let today = atomos_vault::administrator::Day::today();
    let mut answered = std::collections::BTreeSet::new();
    let said = raised
        .into_iter()
        .map(|warning| {
            let named = (warning.entry.kind == Kind::Held)
                .then(|| {
                    acknowledge
                        .iter()
                        .find(|acknowledged| answers(acknowledged, &warning))
                })
                .flatten();
            // Named, it is raised -- whether or not it answers still -- as a
            // machine's acknowledgement is ([`said`]).
            if named.is_some() {
                answered.insert((warning.id(), warning.subject.clone()));
            }
            let lapsed = named.and_then(|acknowledged| lapsed(acknowledged, &warning, today));
            Said {
                because: named
                    .filter(|_| lapsed.is_none())
                    .map(|acknowledged| acknowledged.because.value.clone()),
                lapsed,
                warning,
            }
        })
        .collect();
    (said, answered)
}

/// Each of the project's acknowledgements, in the file at `path`, that no
/// finding of its machines answered -- `answered`, every machine's
/// [`answered_by_the_project`] together -- refused as a finding of its own;
/// said only of every machine of the project, as a part cannot say what the
/// rest raises, and only of an entry the configuration alone raises
/// ([`Known::Configuration`]), the one thing `validate` reads.
#[must_use]
pub fn unanswered_by_the_project(
    path: &str,
    acknowledge: &[crate::schema::acknowledge::Acknowledgement],
    answered: &std::collections::BTreeSet<Answered>,
) -> Vec<Warning> {
    acknowledge
        .iter()
        .filter(|acknowledged| {
            knowable(&acknowledged.warning.value, Known::Configuration)
                && !answered.iter().any(|(id, subject)| {
                    *id == acknowledged.warning.value
                        && subject.as_deref()
                            == acknowledged
                                .subject
                                .as_ref()
                                .map(|subject| subject.value.as_str())
                })
        })
        .map(|acknowledged| {
            answering_nothing(
                acknowledged,
                format!(
                    "{} is acknowledged ({path}: acknowledge, line {}), and no machine of the \
                     project raises it at a line of that file: take the acknowledgement out -- \
                     what a machine's own lines raise is acknowledged in its file",
                    named(acknowledged),
                    acknowledged.warning.defined.line()
                ),
            )
        })
        .collect()
}

/// Whether a finding of the entry `id` is known by what a command has
/// `read`: an identifier of no entry is, as nothing raises it anywhere; one
/// of the finished image's is known to the software-advisory step alone,
/// which holds the image to the feeds -- no command before it or after it
/// does ([`Known::Image`]).
fn knowable(id: &str, read: Known) -> bool {
    entry(id).is_none_or(|known| match known.known {
        Known::Image => read == Known::Image,
        before_or_after => before_or_after <= read,
    })
}

/// One entry of the one catalogue, by its identifier: a finding a command
/// raises, of [`catalogue`], or a check a running machine judges itself
/// by, of the runtime part beneath every program
/// (`atomos_catalogue::runtime`, roadmap M7.18) -- one space of
/// identifiers, whose pages are written alike.
#[must_use]
pub fn entry(id: &str) -> Option<&'static Entry> {
    every().find(|entry| entry.id == id)
}

/// Every entry of the one catalogue: each finding a command raises, of
/// [`catalogue`], then each check a running machine judges itself by, of
/// the runtime part -- the one list every reader of the whole takes, the
/// manual's pages and the repository's alike.
pub fn every() -> impl Iterator<Item = &'static Entry> {
    catalogue().chain(atomos_catalogue::runtime::entries::ENTRIES.iter().copied())
}

/// Every identifier the catalogue answers to: each of [`every`] entry, then
/// each of [`REMOVED`], whose page says why it is raised no more. None is
/// ever given again.
pub fn identifiers() -> impl Iterator<Item = &'static str> {
    every()
        .map(|entry| entry.id)
        .chain(REMOVED.iter().map(|(id, _)| *id))
}

/// The findings no build raises any more, each with why: an
/// acknowledgement of one answers nothing, and is refused saying so rather
/// than as an identifier nobody knows (Q-331).
pub const REMOVED: &[(&str, &str)] = &[
    (
        "large-boot-image",
        "no boot image carries its system any more, and none is too large to start: there is \
         no network boot (Q-404, decision 0063)",
    ),
    (
        "single-administrator",
        "one owner is judged by proportion now, and is a finding only where the project's scale \
         makes it severe: `sole-owner-at-organisation-scale` (decision 0097 as amended \
         2026-12-23)",
    ),
    (
        "databases-in-memory",
        "no machine runs a PostgreSQL of its own any more: PostgreSQL runs only through \
         CloudNativePG in k3s (Q-362, the owner's decision of 2026-12-16)",
    ),
    (
        "proprietary-left-out",
        "no project leaves out what is proprietary any more: every image carries the \
         microcode, firmware and codecs its hardware needs (the owner, 2026-12-29, \
         D-20261229-1147-10; decision 0118 as amended)",
    ),
];

/// The reason an acknowledgement atomos proposes stands with until the
/// person writes theirs: what each item of a refusal's block to copy says in
/// `because` ([`Stopped`]), refused where a configuration is read with it
/// ([`crate::diagnostic::PLACEHOLDER_LEFT_IN`]).
pub const BECAUSE_PROPOSED: &str = "<why it is right anyway>";

/// The last day an acknowledgement atomos proposes stands with until the
/// person writes theirs, where it is to name one: refused as
/// [`BECAUSE_PROPOSED`] is.
pub const EXPIRES_PROPOSED: &str = "<last day as YYYY-MM-DD>";

/// Whether a finding of `entry` is answered only for a while, every
/// acknowledgement of it naming its last day, a year ahead at the most
/// ([`EXCEPTION_REVIEWED_WITHIN`]): a declared cryptographic exception's
/// (Q-412).
#[must_use]
pub fn bounded(entry: &Entry) -> bool {
    entry.id == OLDER_CRYPTOGRAPHY_EXCEPTED.id
}

/// An acknowledgement that names a finding and answers it no more: why, and
/// the acknowledgement as the file writes it, which a renewal replaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lapsed {
    /// Why it answers no more.
    pub why: crate::schema::acknowledge::Lapse,
    /// The acknowledgement, as written.
    pub written: crate::schema::acknowledge::Acknowledgement,
}

impl fmt::Display for Lapsed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.why.fmt(formatter)
    }
}

/// A file's `acknowledge:`, where it writes one: the lines its items stand
/// on, and how far its items' dashes are indented -- where the items of a
/// block that adds to it go, and how; or, where it is written otherwise
/// than one item a line -- in brackets: the reader refuses it written with
/// nothing in it, `acknowledge: []`, before any block is proposed -- the
/// lines it takes from its key on and the items it writes, which the block
/// writes again, one a line, to take its place whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    /// The line of its first item's first field -- or of its key, where it
    /// is replaced.
    pub first: u64,
    /// The line its last item ends on -- or its value, where it is replaced.
    pub last: u64,
    /// The spaces before each item's dash.
    pub indent: usize,
    /// Where it is written otherwise than one item a line: the items it
    /// writes, which the block that replaces it writes again; none for a
    /// block list, which the block's items are added to.
    pub replaced: Option<Vec<crate::schema::acknowledge::Acknowledgement>>,
}

/// The lines an acknowledgement's fields stand on, the first and the last.
fn lines_of(acknowledged: &crate::schema::acknowledge::Acknowledgement) -> (u64, u64) {
    let lines: Vec<u64> = [
        Some(&acknowledged.warning),
        acknowledged.subject.as_ref(),
        acknowledged.digest.as_ref(),
        Some(&acknowledged.because),
        acknowledged.expires.as_ref(),
    ]
    .into_iter()
    .flatten()
    .map(|field| field.defined.line())
    .collect();
    (
        lines.iter().copied().min().unwrap_or_default(),
        lines.iter().copied().max().unwrap_or_default(),
    )
}

/// The `acknowledge:` list `acknowledge` is, as its file writes it --
/// `written` says how, where the file was read for it: none where the file
/// writes no such key. A list written otherwise than one item a line is
/// replaced whole; a block's items' indentation is read from its first's
/// `warning`, written `warning: <identifier>` as atomos writes it, and its
/// end from `written`, where a last field runs over several lines.
#[must_use]
pub fn listed(
    acknowledge: &[crate::schema::acknowledge::Acknowledgement],
    written: Option<&crate::schema::acknowledge::Written>,
) -> Option<Listed> {
    if let Some(written) = written.filter(|written| !written.block) {
        return Some(Listed {
            first: written.lines.0,
            last: written.lines.1,
            indent: "  ".len(),
            replaced: Some(acknowledge.to_vec()),
        });
    }
    let first = acknowledge.first()?;
    let (start, end): (Vec<u64>, Vec<u64>) = acknowledge.iter().map(lines_of).unzip();
    // The key is indented two past the dash, and its value one space past
    // its colon.
    let key = usize::try_from(first.warning.defined.column())
        .unwrap_or_default()
        .saturating_sub(1 + "warning: ".len());
    let last = end.into_iter().max().unwrap_or_default();
    Some(Listed {
        first: start.into_iter().min().unwrap_or_default(),
        last: written.map_or(last, |written| written.lines.1.max(last)),
        indent: key.saturating_sub("- ".len()),
        replaced: None,
    })
}

/// One finding that stops a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stop {
    /// The finding.
    pub warning: Warning,
    /// Whether it is raised at a line of the project's file, rather than
    /// the machine's.
    pub in_the_project: bool,
    /// The acknowledgement that names it and answers it no more, where one
    /// lapsed.
    pub lapsed: Option<Lapsed>,
}

impl Stop {
    /// The entry its label names: the refused finding's own, or -- a held
    /// one no acknowledgement answers -- `finding-not-acknowledged`.
    #[must_use]
    pub fn entry(&self) -> &'static Entry {
        if self.refused() {
            self.warning.entry
        } else {
            &FINDING_NOT_ACKNOWLEDGED
        }
    }

    /// What an acknowledgement answers it by: its identifier, its subject
    /// and the digest of its facts -- one finding, however many machines of
    /// a project raise it at a line of the project's file (S-ACK-7).
    #[must_use]
    pub fn named(&self) -> (&'static str, Option<&str>, Option<String>) {
        (
            self.warning.id(),
            self.warning.subject.as_deref(),
            self.warning.digest(),
        )
    }

    /// Whether it is refused, which no acknowledgement answers: else it is
    /// held until one does.
    fn refused(&self) -> bool {
        self.warning.entry.kind == Kind::Refused
    }

    /// The item of an `acknowledge:` list that answers it
    /// ([`Warning::acknowledgement_item`]). New, its reason
    /// [`BECAUSE_PROPOSED`], and its last day [`EXPIRES_PROPOSED`] where its
    /// entry is answered only for a while ([`bounded`]). Renewing a lapsed
    /// one, never fewer of its keys: its reason and its last day as written
    /// -- a last day to write where its last day passed or it must name an
    /// earlier one -- and the digest of the facts now.
    #[must_use]
    pub fn item(&self) -> String {
        use crate::schema::acknowledge::Lapse;
        let Some(Lapsed { why, written }) = &self.lapsed else {
            return self.warning.acknowledgement_item(
                BECAUSE_PROPOSED,
                bounded(self.warning.entry).then_some(EXPIRES_PROPOSED),
            );
        };
        let expires = match why {
            Lapse::Expired { .. } | Lapse::Unbounded { .. } | Lapse::TooLate { .. } => {
                Some(EXPIRES_PROPOSED)
            }
            _ => written
                .expires
                .as_ref()
                .map(|expires| expires.value.as_str())
                .or_else(|| bounded(self.warning.entry).then_some(EXPIRES_PROPOSED)),
        };
        self.warning
            .acknowledgement_item(&written.because.value, expires)
    }
}

/// The findings that stop a command, of one file: each said for itself,
/// and the one block that acknowledges all those that are held, to copy
/// into the file -- so that a file that holds several findings is answered
/// by one `acknowledge:` list, as it takes only one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stopped {
    /// The file they are said of, as the command names it: the machine's,
    /// or -- said of the project -- the project's; empty where the command
    /// reads no such file and knows nothing of what it writes, as the
    /// hardware's hold on a machine (`atomos doctor`, an update).
    pub path: String,
    /// Whether they are acknowledged in the project's file, rather than the
    /// machine's.
    pub in_the_project: bool,
    /// Each, in the order they were raised.
    pub stops: Vec<Stop>,
    /// The file's `acknowledge:` list, where it writes one.
    pub listed: Option<Listed>,
}

impl Stopped {
    /// The file its acknowledgements go in, in words.
    fn its(&self) -> &'static str {
        if self.in_the_project {
            "the project's file"
        } else {
            "the machine's file"
        }
    }

    /// The diagnostics it is: one for each finding -- what it holds, where
    /// it is raised, what it says and weighs -- and, below its last held
    /// one, the block that acknowledges every held one.
    #[must_use]
    pub fn diagnostics(&self) -> Vec<crate::diagnostic::Diagnostic> {
        let last = self.stops.iter().rposition(|stop| !stop.refused());
        self.stops
            .iter()
            .enumerate()
            .map(|(index, stop)| {
                let mut said = self.said(stop);
                if Some(index) == last {
                    said.notes.extend(self.told());
                    said.block = Some(atomos_output::Verbatim::new(&self.block()));
                }
                said
            })
            .collect()
    }

    /// `stop`, said.
    fn said(&self, stop: &Stop) -> crate::diagnostic::Diagnostic {
        let Stop {
            warning,
            in_the_project,
            lapsed,
        } = stop;
        let (path, id) = (&self.path, warning.id());
        // Its label, `error[<id>]`, is the entry's (`Stop::entry`), said
        // where the command says it.
        let header = if stop.refused() {
            format!("{path}: {}", warning.entry.title)
        } else {
            // What it holds: the build, or -- a finding of the finished
            // image, which the software-advisory step raises after the build
            // -- the image (decision 0162).
            let held = if warning.entry.known == Known::Image {
                "the image back"
            } else {
                "the build"
            };
            format!("{path}: warning[{id}] holds {held} until it is acknowledged")
        };
        let mut said = crate::diagnostic::Diagnostic::new(stop.entry(), header);
        let file = if *in_the_project {
            "the project's file"
        } else {
            path.as_str()
        };
        said.at = Some(match &warning.at {
            Some((field, location)) => format!("{file}, line {}, {field}", location.line),
            None => file.to_owned(),
        });
        said.notes.push(warning.text.clone());
        if stop.refused() {
            return said;
        }
        if let Some(severity) = warning.severity {
            said.notes.push(format!(
                "severity: {severity} -- what is at stake on the machine, against its project's \
                 scale"
            ));
        }
        if let Some(lapse) = lapsed {
            said.notes
                .push(format!("its acknowledgement answers it no more: {lapse}"));
        }
        // How to mend it is its page's, which the note after the last
        // finding names (`Output::read_on`).
        said.notes.push(format!(
            "mend it, or acknowledge it in {}, by the block below",
            self.its()
        ));
        said
    }

    /// The items of the block, one for each finding held -- a finding raised
    /// the same way more than once is answered once -- in the order raised.
    fn items(&self) -> Vec<&Stop> {
        let mut items: Vec<&Stop> = Vec::new();
        for stop in self.stops.iter().filter(|stop| !stop.refused()) {
            if !items.iter().any(|item| item.named() == stop.named()) {
                items.push(stop);
            }
        }
        items
    }

    /// What is said above the block: what it answers, where it goes, what
    /// each item holds, and -- where an item may name one -- its last day.
    #[must_use]
    pub fn told(&self) -> Vec<String> {
        let items = self.items();
        let answers = match items.len() {
            1 => "the finding".to_owned(),
            count => format!("the {count} findings"),
        };
        let renewed: Vec<String> = items
            .iter()
            .filter_map(|stop| stop.lapsed.as_ref())
            .map(|lapsed| match lines_of(&lapsed.written) {
                (first, last) if first == last => format!("line {first}"),
                (first, last) => format!("lines {first} to {last}"),
            })
            .collect();
        let placed = match (&self.listed, renewed.as_slice()) {
            (
                Some(
                    listed @ Listed {
                        replaced: Some(_), ..
                    },
                ),
                _,
            ) => format!(
                "write it into {} in place of {}, where its `acknowledge:` is written otherwise \
                 than one item a line: it writes that list's items again among its own",
                self.its(),
                match (listed.first, listed.last) {
                    (first, last) if first == last => format!("line {first}"),
                    (first, last) => format!("lines {first} to {last}"),
                }
            ),
            (None, _) if self.path.is_empty() => format!(
                "write it into {}, or -- where it writes an `acknowledge:` list -- its items \
                 into that list",
                self.its()
            ),
            (None, _) => format!("write it into {}", self.its()),
            (Some(listed), []) => format!(
                "add its items to the `acknowledge:` list of {}, lines {} to {}",
                self.its(),
                listed.first,
                listed.last
            ),
            (Some(listed), renewed) => format!(
                "add its items to the `acknowledge:` list of {}, lines {} to {}, in place of \
                 the items that answer no more, at {}",
                self.its(),
                listed.first,
                listed.last,
                match renewed {
                    [rest @ .., last] if !rest.is_empty() =>
                        format!("{} and {last}", rest.join(", ")),
                    _ => renewed.concat(),
                }
            ),
        };
        let mut told = vec![format!(
            "one block acknowledges {answers} above: {placed}, each `because:` a sentence of why \
             it is right anyway"
        )];
        if items
            .iter()
            .any(|stop| stop.warning.entry.known != Known::Hardware)
        {
            told.push(
                "an item may say until when it answers, `expires: YYYY-MM-DD`: from the day \
                 after, its finding holds again"
                    .to_owned(),
            );
        }
        told
    }

    /// Whether the block that takes the place of the file's list written
    /// otherwise writes `written`, an item of that list, again: not where
    /// an item of the block renews it, nor where this stop refuses it -- an
    /// acknowledgement of nothing raised, said at its `warning:` to be taken
    /// out -- so that the block pasted as told is accepted.
    fn written_again(
        &self,
        items: &[&Stop],
        written: &crate::schema::acknowledge::Acknowledgement,
    ) -> bool {
        let renewed = items
            .iter()
            .filter_map(|stop| stop.lapsed.as_ref())
            .any(|lapsed| lapsed.written == *written);
        let refused = self.stops.iter().any(|stop| {
            stop.warning.entry.id == ACKNOWLEDGED_BUT_NOT_RAISED.id
                && stop.warning.at == Some(answering_nothing_at(written))
        });
        !renewed && !refused
    }

    /// The block to copy: the `acknowledge:` list of its items, or -- into
    /// a file that writes one a line -- its items alone, indented as that
    /// list's; in place of a list written otherwise, the list of its items
    /// after the file's own, each that answers still written again.
    #[must_use]
    pub fn block(&self) -> String {
        let items = self.items();
        let (head, indent, again) = match &self.listed {
            None => ("acknowledge:\n", 2, Vec::new()),
            Some(Listed {
                replaced: Some(written),
                ..
            }) => (
                "acknowledge:\n",
                2,
                written
                    .iter()
                    .filter(|written| self.written_again(&items, written))
                    .map(acknowledgement_written)
                    .collect(),
            ),
            Some(listed) => ("", listed.indent, Vec::new()),
        };
        let pad = " ".repeat(indent);
        let lines: String = again
            .into_iter()
            .chain(items.iter().map(|stop| stop.item()))
            .flat_map(|item| {
                item.lines()
                    .map(|line| format!("{pad}{line}\n"))
                    .collect::<Vec<_>>()
            })
            .collect();
        format!("{head}{lines}")
    }
}

impl fmt::Display for Stopped {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, said) in self.diagnostics().iter().enumerate() {
            if index > 0 {
                formatter.write_str("\n\n")?;
            }
            write!(formatter, "{}", said.rendered(&|_: &str| None))?;
        }
        Ok(())
    }
}

/// The findings that stop a command, every one at once (decision 0154):
/// each held finding no acknowledgement answers, and each refused one, by
/// the file each is acknowledged in.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub struct Unacknowledged {
    /// Each file's, in the order their first finding was raised.
    pub files: Vec<Stopped>,
}

impl fmt::Display for Unacknowledged {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, stopped) in self.files.iter().enumerate() {
            if index > 0 {
                formatter.write_str("\n\n")?;
            }
            write!(formatter, "{stopped}")?;
        }
        Ok(())
    }
}

impl Unacknowledged {
    /// Wrap into the error variant a command's stop returns.
    #[must_use]
    pub fn at(self) -> crate::error::Error {
        crate::error::Error::Unacknowledged(Box::new(self))
    }

    /// Each finding, with the file it is said of.
    pub fn stops(&self) -> impl Iterator<Item = (&Stopped, &Stop)> {
        self.files
            .iter()
            .flat_map(|stopped| stopped.stops.iter().map(move |stop| (stopped, stop)))
    }
}

/// Whether `said` stops a command: a held finding the configuration does
/// not acknowledge, or a refused one.
#[must_use]
pub fn stops(said: &Said) -> bool {
    match said.warning.entry.kind {
        Kind::Held => said.warning.holds() && said.because.is_none(),
        Kind::Refused => true,
        Kind::Operational | Kind::Information => false,
    }
}

/// Stop where `said`, the findings of the configuration `config` read from
/// `path`, hold a held finding no acknowledgement answers or a refused one
/// (decision 0154): every finding about the configuration's described
/// desired state stops the command until the configuration acknowledges it
/// with a reason, whatever the risk analysis weighs -- the analysis decides
/// whether a finding exists, never that one stops being a stop. The one
/// exception is a finding said alone ([`Warning::said_alone`]), which the
/// catalogue's entry holds elsewhere and its facts here do not (the
/// coordinator's ruling of 2026-12-28). Each is said of the file it is
/// acknowledged in: the file of the acknowledgement that lapsed, where one
/// did, else the machine's, or the project's for what is raised at one of
/// its lines.
///
/// # Errors
///
/// [`Unacknowledged`], naming every such finding at once.
pub fn held(
    path: &str,
    config: &crate::schema::Config,
    said: &[Said],
) -> Result<(), crate::error::Error> {
    let mut files: Vec<Stopped> = Vec::new();
    for said in said.iter().filter(|said| stops(said)) {
        // A finding of an entry with subjects names its own, and one of
        // an entry without names none: else no acknowledgement could
        // answer it, as one names a subject exactly where its entry has
        // them (decision 0154).
        debug_assert_eq!(
            said.warning.entry.subject.is_some(),
            said.warning.subject.is_some(),
            "{} raised with subject {:?}",
            said.warning.id(),
            said.warning.subject
        );
        let mut warning = said.warning.clone();
        // Said as the project's file writes it: `threats`, not the
        // machine's field it is assembled into.
        let written = warning
            .at
            .as_ref()
            .and_then(|(field, location)| config.written_in_the_project(field, *location));
        let in_the_project = written.is_some();
        if let (Some(written), Some((field, _))) = (written, warning.at.as_mut()) {
            *field = written;
        }
        let of_the_project = match &said.lapsed {
            Some(lapsed) => !config.acknowledge.contains(&lapsed.written),
            None => in_the_project,
        };
        let stop = Stop {
            warning,
            in_the_project,
            lapsed: said.lapsed.clone(),
        };
        match files
            .iter_mut()
            .find(|stopped| stopped.in_the_project == of_the_project)
        {
            Some(stopped) => stopped.stops.push(stop),
            None => files.push(Stopped {
                path: path.to_owned(),
                in_the_project: of_the_project,
                stops: vec![stop],
                listed: if of_the_project {
                    listed(
                        &config.project_acknowledge,
                        config.project_acknowledge_written.as_ref(),
                    )
                } else {
                    listed(&config.acknowledge, config.acknowledge_written.as_ref())
                },
            }),
        }
    }
    if files.is_empty() {
        Ok(())
    } else {
        Err(Unacknowledged { files }.at())
    }
}

/// Stop where a finding the configuration `config`, read from `path`, raises
/// by itself ([`of_the_configuration`]) is held and not acknowledged, or
/// where it acknowledges a finding of the configuration's own that it does
/// not raise: what `validate` and `build` hold every configuration to
/// before anything is built -- the build, on the same path, adds what its
/// tree shows ([`Known::Tree`]).
///
/// # Errors
///
/// As [`held`].
pub fn acknowledged(
    path: &str,
    config: &crate::expectations::Claimed,
) -> Result<(), crate::error::Error> {
    held(
        path,
        config,
        &said(
            config,
            of_the_configuration(config),
            Some(Known::Configuration),
        ),
    )
}

/// Every finding the configuration raises by itself: its caveats, what it
/// says that nothing builds yet -- what `validate` and `build` hold it to
/// before anything is built -- and what its own tests leave: the
/// information that one repeats a derived claim, and an application of its
/// own no test asks ([`crate::coverage::findings`]), read off the
/// configuration's one derivation of its claims; and the conflicts between
/// what it adds and what atomos holds
/// ([`crate::conflicts::of_the_configuration`]); each raised at a line of
/// the project's file with the project named among its facts
/// ([`Warning::in_the_project`]).
#[must_use]
pub fn of_the_configuration(config: &crate::expectations::Claimed) -> Vec<Warning> {
    crate::risk::judged(
        config,
        crate::caveats::derive(config)
            .into_iter()
            .chain(
                crate::unbuilt::derive(config)
                    .iter()
                    .map(|unbuilt| of_its_project(config, unbuilt.warning())),
            )
            .chain(crate::coverage::findings(config))
            .chain(crate::observation::of_services(config))
            .chain(crate::conflicts::of_the_configuration(config))
            .chain(crate::schema::diagnostics::raised(config))
            .chain(crate::schema::diagnostics::crowds_the_journal(config))
            .chain(crate::schema::diagnostics::past_its_date(
                config,
                atomos_vault::administrator::Day::of(std::time::SystemTime::now()),
            ))
            .collect(),
    )
}

/// `warning` as `config` raises it: where it is raised at a line of the
/// project's file ([`of_the_project`]), with the project named among its
/// facts ([`Warning::in_the_project`]) -- what every producer of a machine's
/// findings hands on.
#[must_use]
pub fn of_its_project(config: &crate::schema::Config, warning: Warning) -> Warning {
    if of_the_project(config, &warning) {
        warning.in_the_project(&config.project)
    } else {
        warning
    }
}

#[cfg(test)]
mod tests {
    use atomos_catalogue::Category;

    use super::{Entry, Kind, acknowledged_value, catalogue, entry};

    /// Verifies: a digest and a day are written plain, as every file and
    /// page writes them, where atomos's reader reads them as text, and
    /// everything else as the configuration's editor writes text.
    /// Technique: equivalence partitioning -- a digest a digit begins and
    /// one a letter begins, a digest that reads as a number, a day, free
    /// text. Oracle: the reader's grammar of a plain scalar
    /// (`atomos_yaml::resolution`).
    #[test]
    fn a_digest_and_a_day_are_written_plain_where_they_read_as_text() {
        let digits = "6".repeat(64);
        let exponent = format!("1e{}", "2".repeat(62));
        for (value, written) in [
            (
                "68e5d9d4659470b85a3919e06b18ebdc8f21bfd29b5976fd215f070e4cc5f941",
                "68e5d9d4659470b85a3919e06b18ebdc8f21bfd29b5976fd215f070e4cc5f941".to_owned(),
            ),
            (
                "f01a7457a27e5d618fb14a15838d0b5eca0ef3f63cf29f93b1baf128b84dca1d",
                "f01a7457a27e5d618fb14a15838d0b5eca0ef3f63cf29f93b1baf128b84dca1d".to_owned(),
            ),
            (digits.as_str(), format!("'{digits}'")),
            (exponent.as_str(), format!("'{exponent}'")),
            ("2027-06-30", "2027-06-30".to_owned()),
            ("12", "'12'".to_owned()),
            ("why: this", "'why: this'".to_owned()),
            ("the pool is scratch", "the pool is scratch".to_owned()),
        ] {
            assert_eq!(acknowledged_value(value), written, "{value}");
        }
    }

    #[test]
    fn every_identifier_is_one_entry_s_and_written_as_a_page_is_named() {
        let every: Vec<&Entry> = catalogue().collect();
        for (index, one) in every.iter().enumerate() {
            assert!(
                !one.id.is_empty()
                    && one.id.split('-').all(|word| !word.is_empty()
                        && word
                            .bytes()
                            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())),
                "{:?}: lower case, words joined by hyphens",
                one.id
            );
            assert!(
                every[index + 1..].iter().all(|other| other.id != one.id),
                "{:?} twice",
                one.id
            );
            assert_eq!(entry(one.id).map(|found| found.id), Some(one.id));
        }
        assert_eq!(entry("no-such-warning"), None);
    }

    /// Verifies: REQ-OBSERVE-369. Technique: exhaustive. Oracle:
    /// specification.
    #[test]
    fn the_runtime_entries_are_of_the_one_catalogue_and_its_one_space_of_identifiers() {
        // Every runtime entry is found by the one lookup, and no identifier
        // names both a finding a command raises and a check a running
        // machine judges (roadmap M7.18; decision 0042's one catalogue).
        for one in atomos_catalogue::runtime::entries::ENTRIES {
            assert_eq!(entry(one.id), Some(*one));
            assert!(
                catalogue().all(|built| built.id != one.id),
                "{:?} twice",
                one.id
            );
        }
        // Nor does a foreign entry, systemd's message read by its entry,
        // take an identifier of the findings' or the checks' (decision 0256
        // as amended 2026-12-29).
        for foreign in atomos_catalogue::journal::systemd::ENTRIES {
            assert_eq!(entry(foreign.id), None, "{:?} twice", foreign.id);
        }
    }

    #[test]
    fn what_one_run_met_is_never_held_and_only_a_held_entry_has_a_subject() {
        for one in catalogue() {
            if matches!(
                one.category,
                Category::Build | Category::Test | Category::Scan
            ) {
                assert!(
                    matches!(one.kind, Kind::Operational | Kind::Information),
                    "{}",
                    one.id
                );
            }
            if one.subject.is_some() {
                assert_eq!(one.kind, Kind::Held, "{}", one.id);
            }
        }
    }

    /// Error guessing (CONTRIBUTING §6a: a rendering never says less than
    /// it was asked without failing): a stop written to a writer that
    /// takes `accepted` writes and refuses the next fails, whichever write
    /// that is -- its severity's and its lapse's lines among them -- and
    /// one that takes every write gets the whole rendering.
    #[test]
    fn a_stop_fails_where_what_it_is_written_to_fails_at_any_of_its_lines() {
        use std::fmt::Write as _;

        use super::{CLIENTS_NOT_ISOLATED, Lapsed, Severity, Stop, Stopped, Warning, listed};
        use crate::schema::acknowledge::{Acknowledgement, Lapse};

        /// Takes `left` writes, and refuses every one after.
        struct Taking {
            left: usize,
            taken: String,
        }
        impl std::fmt::Write for Taking {
            fn write_str(&mut self, text: &str) -> std::fmt::Result {
                if self.left == 0 {
                    return Err(std::fmt::Error);
                }
                self.left -= 1;
                self.taken.push_str(text);
                Ok(())
            }
        }
        let written = |value: &str, line: u64| {
            atomos_yaml::Spanned::new(
                value.to_owned(),
                atomos_text_location::Location::new(line, 16, 0),
            )
        };
        let acknowledged = Acknowledgement {
            warning: written("clients-not-isolated", 14),
            subject: Some(written("lan", 15)),
            digest: None,
            because: written("its phones call each other", 16),
            expires: Some(written("2026-01-31", 17)),
            signers: Vec::new(),
            proposed_by: None,
        };
        let stop = |warning: Warning| Stop {
            warning,
            in_the_project: false,
            lapsed: None,
        };
        let stopped = Stopped {
            path: "gw.atomos.yaml".to_owned(),
            in_the_project: false,
            stops: vec![Stop {
                lapsed: Some(Lapsed {
                    why: Lapse::Expired {
                        on: "2026-01-31".parse().expect("a day"),
                    },
                    written: acknowledged.clone(),
                }),
                ..stop(
                    Warning::held(
                        &CLIENTS_NOT_ISOLATED,
                        "networks.isolation: none",
                        "the clients reach each other unfiltered",
                    )
                    .of("lan")
                    .weighed(Severity::High),
                )
            }],
            listed: listed(std::slice::from_ref(&acknowledged), None),
        };
        let whole = stopped.to_string();
        assert!(
            whole.contains("\n  = severity: high -- ")
                && whole.contains(
                    "\n  = its acknowledgement answers it no more: it expired on 2026-01-31"
                ),
            "{whole}"
        );
        let mut accepted = 0;
        loop {
            let mut taking = Taking {
                left: accepted,
                taken: String::new(),
            };
            if write!(taking, "{stopped}").is_ok() {
                assert_eq!(taking.taken, whole);
                break;
            }
            assert!(whole.starts_with(&taking.taken), "{accepted}");
            accepted += 1;
        }
        assert!(
            accepted > 10,
            "every line is a write of its own: {accepted}"
        );
    }

    /// Verifies: each refusal of an acknowledgement as answering nothing --
    /// nothing raises it, it is said without holding, no machine raises it
    /// at the project's lines -- is known by the block that takes the place
    /// of the list written otherwise it stands in, which leaves its item out
    /// (the interdiff reviews of acknowledgeform, finding 1 each: one entry
    /// and place, by construction). Technique: partition -- each of the
    /// three refusals. Oracle: the block's items, the held finding's alone.
    #[test]
    fn each_refusal_of_an_acknowledgement_leaves_its_item_out_of_a_replacing_block() {
        use super::{
            CLIENTS_NOT_ISOLATED, Stop, Stopped, Warning, holds_nothing, listed, not_raised,
            unanswered_by_the_project,
        };
        use crate::schema::acknowledge::{Acknowledgement, Written};

        let written = |value: &str, column: u64| {
            atomos_yaml::Spanned::new(
                value.to_owned(),
                atomos_text_location::Location::new(3, column, 0),
            )
        };
        let acknowledged = Acknowledgement {
            warning: written("dns-without-dnssec", 24),
            subject: None,
            digest: None,
            because: written("the resolvers upstream check it", 66),
            expires: None,
            signers: Vec::new(),
            proposed_by: None,
        };
        let refusals = [
            not_raised(&acknowledged),
            holds_nothing(&acknowledged),
            unanswered_by_the_project(
                "atomos.project.yaml",
                std::slice::from_ref(&acknowledged),
                &std::collections::BTreeSet::new(),
            )
            .into_iter()
            .next()
            .expect("raised at no line of the project's"),
        ];
        let stop = |warning: Warning| Stop {
            warning,
            in_the_project: false,
            lapsed: None,
        };
        for refusal in refusals {
            let stopped = Stopped {
                path: "gw.atomos.yaml".to_owned(),
                in_the_project: false,
                stops: vec![
                    stop(refusal),
                    stop(
                        Warning::held(
                            &CLIENTS_NOT_ISOLATED,
                            "networks.isolation: none",
                            "the clients reach each other unfiltered",
                        )
                        .of("lan"),
                    ),
                ],
                listed: listed(
                    std::slice::from_ref(&acknowledged),
                    Some(&Written {
                        lines: (3, 3),
                        block: false,
                    }),
                ),
            };
            let block = stopped.block();
            assert_eq!(block.matches("- warning: ").count(), 1, "{block}");
            assert!(block.contains("- warning: clients-not-isolated"), "{block}");
        }
    }

    /// Partition of the findings a stop says otherwise: one the risk
    /// analysis does not weigh -- the hardware's, the installer's -- is said
    /// with what it says and how to answer it, and its item names no last
    /// day, which the hardware's takes none; a finding of the finished image
    /// holds the image back, never the build (decision 0162).
    #[test]
    fn a_stop_of_the_hardware_or_of_the_image_says_what_it_holds() {
        use super::{Stop, Stopped, Warning};

        let stop = |warning: Warning| Stop {
            warning,
            in_the_project: false,
            lapsed: None,
        };
        let unweighed = Stopped {
            path: "gw.atomos.yaml".to_owned(),
            in_the_project: false,
            stops: vec![stop(Warning::new(
                &super::BELOW_RECOMMENDED_MEMORY,
                "4 GiB, and 8 recommended",
            ))],
            listed: None,
        };
        assert_eq!(
            unweighed.to_string(),
            "gw.atomos.yaml: warning[below-recommended-memory] holds the build until it is \
             acknowledged\n --> gw.atomos.yaml\n  = 4 GiB, and 8 recommended\n  = mend it, or \
             acknowledge it in the machine's file, by the block below\n  = one block \
             acknowledges the finding above: \
             write it into the machine's file, each `because:` a sentence of why it is right \
             anyway\n      acknowledge:\n        - warning: below-recommended-memory\n          \
             because: <why it is right anyway>"
        );
        assert_eq!(unweighed.stops[0].entry().id, "finding-not-acknowledged");
        let refused = stop(Warning::new(
            &super::ACKNOWLEDGED_BUT_NOT_RAISED,
            "nothing raises it",
        ));
        assert_eq!(refused.entry().id, "acknowledged-but-not-raised");
        // A finding of the finished image holds the image back, never the
        // build, which the step runs after (decision 0162).
        let of_the_image = Stopped {
            stops: vec![stop(
                Warning::held(&super::VULNERABLE_PACKAGE, "openssh 1:9.2p1-2", "CVE-1")
                    .of("openssh 1:9.2p1-2"),
            )],
            ..unweighed
        };
        assert!(
            of_the_image.to_string().starts_with(
                "gw.atomos.yaml: warning[vulnerable-package] holds the image back until it is \
                 acknowledged\n"
            ),
            "{of_the_image}"
        );
    }

    /// Partition of the facts a digest binds (evening item 3.4 (a), the
    /// review's finding 3): its identifier, its subject and the facts its
    /// producer names -- a change of any is another digest -- in SHA-256's 64
    /// lower-case hexadecimal digits; what it says, where it was raised and
    /// how severe it is are no facts of it. A finding acknowledged for no
    /// facts has none.
    #[test]
    fn a_finding_s_digest_binds_its_identifier_subject_and_facts() {
        use super::{BELOW_RECOMMENDED_MEMORY, POOL_ON_EXTERNAL_DISKS, Severity, Warning};
        let held = |facts: &str, text: &str| {
            Warning::held(&POOL_ON_EXTERNAL_DISKS, facts, text).of("data")
        };
        let one = held("pools.external: true", "data may be taken out");
        let digest = one.digest().expect("a held finding's");
        // The framed digest (`digest::framed`, domain "atomos finding facts") of
        // "pool-on-external-disks", "data", "pools.external: true", as an independent
        // implementation (Python's hashlib over the length-prefixed fields) computes it.
        assert_eq!(
            digest,
            "f1cd8b0d49e8e0028fb7c5aa9e7e1b96b3cb146725bf2a121545015b3253f896"
        );
        assert_ne!(one.clone().of("backup").digest(), Some(digest.clone()));
        assert_ne!(
            held("pools.external: false", "data may be taken out").digest(),
            Some(digest.clone())
        );
        // Reworded, weighed, or raised at another line: the same facts.
        assert_eq!(
            held("pools.external: true", "other words, line 268").digest(),
            Some(digest.clone())
        );
        assert_eq!(
            one.clone().weighed(Severity::High).digest(),
            Some(digest.clone())
        );
        assert_eq!(
            one.at(
                "pools.external",
                crate::error::Location { line: 4, column: 3 }
            )
            .digest(),
            Some(digest)
        );
        assert_eq!(
            Warning::new(&BELOW_RECOMMENDED_MEMORY, "4 GiB, and 8 recommended").digest(),
            None
        );
    }

    #[test]
    fn kinds_are_as_declared_and_said_by_their_words() {
        use super::{ARCHIVE_NOT_ASKED, NOT_KEPT, PACKAGE_UNIT_DISABLED};
        assert_eq!(PACKAGE_UNIT_DISABLED.kind, Kind::Information);
        assert_eq!(NOT_KEPT.kind, Kind::Information);
        assert_ne!(ARCHIVE_NOT_ASKED.kind, Kind::Information);
        for (kind, word) in [
            (Kind::Held, "held until acknowledged"),
            (Kind::Operational, "operational"),
            (Kind::Information, "information"),
            (Kind::Refused, "refused"),
        ] {
            assert_eq!(kind.word(), word);
        }
        for (category, word) in [
            (Category::Security, "security"),
            (Category::Reliability, "reliability"),
            (Category::Sense, "configuration sense"),
            (Category::Unbuilt, "not built yet"),
            (Category::Build, "the run"),
            (Category::Hardware, "the hardware"),
            (Category::Test, "the test"),
            (Category::Scan, "the scan"),
        ] {
            assert_eq!(category.to_string(), word);
        }
    }
}
