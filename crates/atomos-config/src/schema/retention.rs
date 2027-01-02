// SPDX-License-Identifier: Apache-2.0

//! `retention` ([decision 0160], Q-562): how long the project keeps each
//! class of the data its machines hold, and how long a hub keeps a backup.
//!
//! Every kind of data atomos keeps belongs to exactly one of three classes,
//! and each class has one period, written once in the project's file; the
//! backups' period stands beside them (the owner's answer of 2026-12-22 to
//! evening item 15.3: "the journal's days and the backups' days stand in
//! the project's `retention`"):
//!
//! ```yaml
//! retention:
//!   security_evidence: 90d
//!   backups: 90d
//! ```
//!
//! - **Personal detail** ([`Class::PersonalDetail`]): what names a person or
//!   a client -- flow records, DNS queries and refusals with the client's
//!   address, intrusion-detection hits with addresses, an application's own
//!   logs and traces. Short: kept for what security needs and no longer.
//! - **Security evidence** ([`Class::SecurityEvidence`]): the journal,
//!   incidents, containment acts, the audit trail. Long enough to look back
//!   at an attack found weeks after it began.
//! - **Anonymous aggregates** ([`Class::AnonymousAggregates`]): counters and
//!   trends with no person in them. A year and a month, so that a month
//!   compares with the same month a year before.
//!
//! Each period is a **choice** (Q-518, decision 0100): the owner's rule of
//! 2026-12-15 makes retention the project's to set, "because works councils
//! differ". It is written in the project's file, its one home, and exactly
//! where it applies (D7): a class applies where the project keeps a kind of
//! data of it ([`Class::kept`]). Every project keeps its machines' journals,
//! so `security_evidence` is written in every one; the other two are
//! written once something the project builds keeps their kinds, and are
//! refused before, since a period nothing keeps by does nothing (§11b).
//!
//! The recommendations ([`Class::recommended`]) are researched from the
//! norms, each with its source ([`Class::source`]); the manual's page
//! "Retention" sets them out with their ranges and the works council's part.
//!
//! **The backups' period is no class** ([`Key::Backups`]). A backup is a
//! copy of whatever a machine holds -- a person's files, a service's data,
//! its journal -- and its period says how far back a restore reaches, not
//! how long a kind of data is kept: no kind of [`DataKind`] is a backup, and
//! decision 0160's classes stay three. It is a choice where a pool of the
//! project holds its site's backups, and its bounds are the backup's own:
//! from the days between two backups -- a hub that kept a backup for less
//! than the time to the next would hold none in between -- to
//! [`LONGEST_DAYS`]. A kind of data a backup copies keeps its class's period
//! there too: a copy of the journal is journal (decision 0160, the
//! coordinator's ruling of 2026-12-23), aged by the security evidence's
//! wherever it is kept, which the hub's thinning applies once it judges each
//! dataset by the one thinning function (roadmap M10.12).
//!
//! **One period per kind of data.** Every kind ([`DataKind`]) has its class
//! by a function ([`DataKind::class`]), so a kind without one does not
//! compile, and every period a program applies is read here
//! ([`Periods::of`]): the journal's, the stores' and every later keeper's.
//! The backups' period is no kind's and is read apart, by the hub that
//! keeps them ([`crate::schema::backup`]).
//! What reads a kind of data over a window -- a dashboard, a buffer, a
//! search -- is a [`Consumer`], refused where it needs a kind longer than
//! its class keeps it ([`outlived`], the catalogue's
//! [`crate::warnings::RETENTION_OUTLIVED`]). No field of the configuration
//! writes such a window yet: each consumer's carrier (the telemetry stores,
//! roadmap M7.6; flows, M7.53) hands its window to [`outlived`] from
//! `validate` as it lands.
//!
//! **An incident holds what belongs to it** ([`Hold`]): the personal detail
//! an incident concerns is kept past its period until the incident is
//! closed. Whoever deletes by age asks [`Periods::kept`], which judges an
//! item's age against a true time and every hold.
//!
//! [decision 0160]: ../../../../docs/decisions/0160-three-retention-classes.md

use std::net::IpAddr;

use atomos_yaml::Spanned;
use serde::Deserialize;

use super::at;
use super::units::Duration;
use crate::error::{Error, Location};
use crate::schema::registry::{Absence, Block, Described, Field, Kind};

/// The longest a class may keep anything, or a hub a backup, in days: ten
/// years, the longest retention duty commercial law commonly sets, past
/// which a number is a mistake rather than a decision.
pub const LONGEST_DAYS: u64 = 3650;

/// How long atomos recommends a hub keeps a backup, in days: 90, a quarter
/// -- longer than an intrusion commonly goes unseen before the data it
/// encrypted is missed.
pub const BACKUPS_DAYS: u64 = 90;

/// A day, in seconds.
const DAY: i64 = 86_400;

/// A class of the data atomos keeps (decision 0160).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Class {
    /// What names a person or a client: flows, DNS queries and refusals
    /// with the client's address, intrusion-detection hits with addresses,
    /// an application's logs and traces.
    PersonalDetail,
    /// The journal, incidents, containment acts and the audit trail.
    SecurityEvidence,
    /// Counters and trends with no person in them.
    AnonymousAggregates,
}

impl Class {
    /// Every class, in the order the block writes them.
    pub const ALL: [Self; 3] = [
        Self::PersonalDetail,
        Self::SecurityEvidence,
        Self::AnonymousAggregates,
    ];

    /// Its key in the `retention` block.
    #[must_use]
    pub const fn key(self) -> &'static str {
        match self {
            Self::PersonalDetail => "personal_detail",
            Self::SecurityEvidence => "security_evidence",
            Self::AnonymousAggregates => "anonymous_aggregates",
        }
    }

    /// Its word, as a sentence says it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::PersonalDetail => "personal detail",
            Self::SecurityEvidence => "security evidence",
            Self::AnonymousAggregates => "anonymous aggregates",
        }
    }

    /// The days atomos recommends the class is kept: what `atomos init`
    /// writes and a refusal of a project that writes none proposes.
    ///
    /// - Personal detail, **7 days**: the German Federal Court of Justice
    ///   held seven days' keeping of the addresses a network's users had
    ///   lawful for finding and stopping faults and abuse (BGH, III ZR
    ///   391/13, 2014-07-03), and the Federal Commissioner for Data
    ///   Protection recommends seven days for logs naming addresses. The
    ///   GDPR's storage limitation (Art. 5(1)(e)) and data minimisation
    ///   (Art. 5(1)(c)) keep it at the low end.
    /// - Security evidence, **90 days**: the BSI's minimum standard for
    ///   logging and detecting cyber attacks (version 2.1, 2024) asks that
    ///   logs relevant to detection be kept for ninety days, long enough to
    ///   look back at an attack found weeks after it began; ISO/IEC
    ///   27002:2022 8.15 asks for a stated retention that serves evidence.
    ///   The literature's range runs to a year (PCI DSS 4.0 10.5.1, the US
    ///   OMB's M-21-31); ninety days is the norm the BSI sets for Germany,
    ///   and the low end that data minimisation favours.
    /// - Anonymous aggregates, **397 days**: a month compared with the same
    ///   month a year before needs a year and that month -- at most a leap
    ///   year and 31 days. Aggregates hold no person (GDPR recital 26), so
    ///   nothing asks for less.
    #[must_use]
    pub const fn recommended(self) -> u64 {
        match self {
            Self::PersonalDetail => 7,
            Self::SecurityEvidence => 90,
            Self::AnonymousAggregates => 397,
        }
    }

    /// Why its recommendation is what it is, with its source: the comment
    /// `init` writes beside it and the refusal of a missing one gives.
    #[must_use]
    pub const fn source(self) -> &'static str {
        match self {
            Self::PersonalDetail => {
                "what names a person or a client is kept for finding and stopping abuse and no \
                 longer: seven days, as the BGH held lawful for addresses (III ZR 391/13) and the \
                 GDPR's storage limitation (Art. 5(1)(e)) favours"
            }
            Self::SecurityEvidence => {
                "the journal, incidents, containment and the audit: an attack is commonly found \
                 weeks after it began, and the BSI's minimum standard for logging (2.1, 2024) \
                 keeps what detection needs for ninety days"
            }
            Self::AnonymousAggregates => {
                "trends with no person in them: a year and the longest month, so that a month \
                 compares with the same month a year before"
            }
        }
    }

    /// The comment `init` writes beside its line: [`Class::source`] in a
    /// few words.
    #[must_use]
    pub const fn comment(self) -> &'static str {
        match self {
            Self::PersonalDetail => "addresses and names: for stopping abuse, no longer (BGH)",
            Self::SecurityEvidence => {
                "the journal, incidents, the audit: attacks surface late (BSI)"
            }
            Self::AnonymousAggregates => "trends: a month against the same month a year before",
        }
    }

    /// Whether the project keeps a kind of data of this class: where its
    /// period applies (D7), a consequence of what the project builds.
    ///
    /// Every machine keeps its journal, which is security evidence. Nothing
    /// atomos builds yet keeps personal detail apart from the journal --
    /// the resolver's refusal lines stay in it until they are kept apart
    /// (decision 0160's consequences; roadmap M7.69) -- nor anonymous
    /// aggregates, which the telemetry stores will keep (roadmap M7.6). A
    /// carrier that builds a keeper of one adds its kind here.
    #[must_use]
    pub fn kept(self) -> bool {
        DataKind::ALL
            .iter()
            .any(|kind| kind.class() == self && kind.is_kept())
    }

    /// Why it is refused where nothing the project builds keeps it: what
    /// will.
    #[must_use]
    pub const fn kept_by(self) -> &'static str {
        match self {
            Self::PersonalDetail => {
                "nothing this project builds keeps personal detail apart from the journal yet: \
                 the resolver's refusal lines stay in the journal, kept as security evidence, \
                 until they are kept apart (decision 0160; roadmap M7.69), and flows come with \
                 roadmap M7.53"
            }
            Self::SecurityEvidence => "every machine keeps its journal",
            Self::AnonymousAggregates => {
                "nothing this project builds keeps anonymous aggregates yet: the telemetry \
                 stores keep them (roadmap M7.6)"
            }
        }
    }
}

/// A kind of data atomos keeps, each of exactly one class
/// ([`DataKind::class`], decision 0160: "every kind of data atomos keeps
/// belongs to exactly one class").
///
/// A kind is named here once a decision or a row names it, whether or not
/// its keeper is built: [`DataKind::is_kept`] says which are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DataKind {
    /// A machine's journal (Q-136), as the machine keeps it -- its period
    /// is the security evidence's (decision 0160, the reconciliation's
    /// A48).
    Journal,
    /// A machine's journal as the project's telemetry store keeps it, once
    /// shipped (decision 0122, roadmap M7.6): the same evidence.
    ShippedJournal,
    /// Incidents' records (decision 0083).
    Incidents,
    /// Containment acts (decision 0161).
    Containment,
    /// The audit trail of administrators' acts.
    Audit,
    /// The records of atomos's ledgers, the chained evidence decision 0307
    /// keeps in one engine: today the velocity brake's decisions (decision
    /// 0097), and the journal's checkpoints, the project's acts and backups'
    /// provenance as each becomes a ledger.
    LedgerRecords,
    /// The resolver's refusals, each with the client's address (decision
    /// 0089, amended by 0160).
    DnsRefusals,
    /// DNS queries with the client's address.
    DnsQueries,
    /// Flow records (roadmap M7.53).
    Flows,
    /// Intrusion-detection hits with addresses.
    IntrusionDetections,
    /// An application's logs (evening item 7.5, decided (b)).
    WorkloadLogs,
    /// An application's traces (evening item 7.5, decided (b); M5.107).
    WorkloadTraces,
    /// An application's metrics whose application says they carry personal
    /// data -- presence, location (evening item 7.5, decided (b)).
    WorkloadPersonalMetrics,
    /// An application's metrics with no person in them (evening item 7.5,
    /// decided (b)).
    WorkloadMetrics,
    /// atomos's own metrics from its programs (roadmap M7.2): counters with
    /// no person in them.
    MachineMetrics,
}

impl DataKind {
    /// Every kind.
    pub const ALL: [Self; 15] = [
        Self::Journal,
        Self::ShippedJournal,
        Self::Incidents,
        Self::Containment,
        Self::Audit,
        Self::LedgerRecords,
        Self::DnsRefusals,
        Self::DnsQueries,
        Self::Flows,
        Self::IntrusionDetections,
        Self::WorkloadLogs,
        Self::WorkloadTraces,
        Self::WorkloadPersonalMetrics,
        Self::WorkloadMetrics,
        Self::MachineMetrics,
    ];

    /// Its class: exactly one, by this function alone.
    #[must_use]
    pub const fn class(self) -> Class {
        match self {
            Self::Journal
            | Self::ShippedJournal
            | Self::Incidents
            | Self::Containment
            | Self::Audit
            | Self::LedgerRecords => Class::SecurityEvidence,
            Self::DnsRefusals
            | Self::DnsQueries
            | Self::Flows
            | Self::IntrusionDetections
            | Self::WorkloadLogs
            | Self::WorkloadTraces
            | Self::WorkloadPersonalMetrics => Class::PersonalDetail,
            Self::WorkloadMetrics | Self::MachineMetrics => Class::AnonymousAggregates,
        }
    }

    /// Its word, as a sentence says it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Journal => "the journal",
            Self::ShippedJournal => "the shipped journal",
            Self::Incidents => "incidents",
            Self::Containment => "containment acts",
            Self::Audit => "the audit trail",
            Self::LedgerRecords => "the ledgers' records",
            Self::DnsRefusals => "the resolver's refusals",
            Self::DnsQueries => "DNS queries",
            Self::Flows => "flow records",
            Self::IntrusionDetections => "intrusion-detection hits",
            Self::WorkloadLogs => "an application's logs",
            Self::WorkloadTraces => "an application's traces",
            Self::WorkloadPersonalMetrics => "an application's personal metrics",
            Self::WorkloadMetrics => "an application's metrics",
            Self::MachineMetrics => "atomos's own metrics",
        }
    }

    /// Whether atomos builds a keeper of it, apart from the others: the
    /// journal and the velocity brake's ledger today. The resolver's
    /// refusals are kept, but inside the journal and for its period, until
    /// they are kept apart (decision 0160's consequences); each later
    /// keeper turns its kind on here.
    #[must_use]
    pub const fn is_kept(self) -> bool {
        matches!(self, Self::Journal | Self::LedgerRecords)
    }
}

/// A key of the `retention` block: the period of a class of decision 0160,
/// or the backups' -- no class, but how far back a restore reaches (the
/// module's "The backups' period is no class").
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Key {
    /// A class's period.
    Class(Class),
    /// How long a hub keeps a backup.
    Backups,
}

impl Key {
    /// Every key, in the order the block writes them: the classes, then the
    /// backups.
    pub const ALL: [Self; 4] = [
        Self::Class(Class::PersonalDetail),
        Self::Class(Class::SecurityEvidence),
        Self::Class(Class::AnonymousAggregates),
        Self::Backups,
    ];

    /// As the block writes it.
    #[must_use]
    pub const fn key(self) -> &'static str {
        match self {
            Self::Class(class) => class.key(),
            Self::Backups => "backups",
        }
    }

    /// Its word, as a sentence says it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Class(class) => class.word(),
            Self::Backups => "backups",
        }
    }

    /// The days atomos recommends: a class's [`Class::recommended`], and
    /// [`BACKUPS_DAYS`] for the backups.
    #[must_use]
    pub const fn recommended(self) -> u64 {
        match self {
            Self::Class(class) => class.recommended(),
            Self::Backups => BACKUPS_DAYS,
        }
    }

    /// Why its recommendation is what it is: what the refusal of a missing
    /// one gives.
    #[must_use]
    pub const fn source(self) -> &'static str {
        match self {
            Self::Class(class) => class.source(),
            Self::Backups => {
                "a pool of the project holds its site's backups: a hub keeps each a quarter, \
                 longer than an intrusion commonly goes unseen before the data it encrypted is \
                 missed"
            }
        }
    }

    /// The comment `init` writes beside its line.
    #[must_use]
    pub const fn comment(self) -> &'static str {
        match self {
            Self::Class(class) => class.comment(),
            Self::Backups => "how far back a restore reaches",
        }
    }
}

/// The project's `retention` block, as its file writes it: each class's
/// period, written where it applies ([`Class::kept`]), and the backups',
/// where a pool of the project holds them.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Retention {
    /// How long personal detail is kept: whole days.
    #[serde(default)]
    pub personal_detail: Option<Spanned<Duration>>,
    /// How long security evidence is kept: whole days.
    #[serde(default)]
    pub security_evidence: Option<Spanned<Duration>>,
    /// How long anonymous aggregates are kept: whole days.
    #[serde(default)]
    pub anonymous_aggregates: Option<Spanned<Duration>>,
    /// How long a hub keeps a backup: whole days.
    #[serde(default)]
    pub backups: Option<Spanned<Duration>>,
}

impl Described for Retention {
    const BLOCK: &'static Block = {
        let (personal_detail, security_evidence, anonymous_aggregates, backups) = match None::<&Self>
        {
            Some(Self {
                personal_detail,
                security_evidence,
                anonymous_aggregates,
                backups,
            }) => (
                Some(personal_detail),
                Some(security_evidence),
                Some(anonymous_aggregates),
                Some(backups),
            ),
            None => (None, None, None, None),
        };
        &Block {
            name: "Retention",
            help: "How long the project keeps each class of the data its machines hold \
                   (decision 0160), and how long a hub keeps a backup: each period written \
                   where it applies.",
            closed: true,
            fields: &[
                Field::of(
                    personal_detail,
                    "personal_detail",
                    Kind::Choice,
                    Absence::Unwritten(
                        "choice-not-written: where the project keeps personal detail apart from \
                         the journal, which nothing it builds does before the resolver's refusal \
                         lines are kept apart (roadmap M7.69) or flows are kept (M7.53), and \
                         refused before; 7d is recommended",
                    ),
                    "How long personal detail is kept: whole days.",
                )
                .recommending(crate::choices::recommended_personal_detail),
                Field::of(
                    security_evidence,
                    "security_evidence",
                    Kind::Choice,
                    Absence::Unwritten(
                        "choice-not-written: in every project, the journal's period among the \
                         evidence's; 90d is recommended",
                    ),
                    "How long security evidence is kept: whole days.",
                )
                .recommending(crate::choices::recommended_security_evidence),
                Field::of(
                    anonymous_aggregates,
                    "anonymous_aggregates",
                    Kind::Choice,
                    Absence::Unwritten(
                        "choice-not-written: where the project keeps anonymous aggregates, which \
                         nothing it builds does before the telemetry stores (roadmap M7.6), and \
                         refused before; 397d is recommended",
                    ),
                    "How long anonymous aggregates are kept: whole days.",
                )
                .recommending(crate::choices::recommended_anonymous_aggregates),
                Field::of(
                    backups,
                    "backups",
                    Kind::Choice,
                    Absence::Unwritten(
                        "choice-not-written: where a pool of the project holds its site's \
                         backups, and refused where none does; 90d is recommended",
                    ),
                    "How long a hub keeps a backup: whole days, from the days between two \
                     backups (`backup.every`) to 3650d -- how far back a restore reaches.",
                )
                .recommending(crate::choices::recommended_backups),
            ],
        }
    };
}

impl Retention {
    /// The period the block writes for `key`, where it writes one.
    #[must_use]
    pub fn written(&self, key: Key) -> Option<&Spanned<Duration>> {
        match key {
            Key::Class(Class::PersonalDetail) => self.personal_detail.as_ref(),
            Key::Class(Class::SecurityEvidence) => self.security_evidence.as_ref(),
            Key::Class(Class::AnonymousAggregates) => self.anonymous_aggregates.as_ref(),
            Key::Backups => self.backups.as_ref(),
        }
    }

    /// The field that holds `key`'s period, for a recommendation to fill.
    pub fn written_mut(&mut self, key: Key) -> &mut Option<Spanned<Duration>> {
        match key {
            Key::Class(Class::PersonalDetail) => &mut self.personal_detail,
            Key::Class(Class::SecurityEvidence) => &mut self.security_evidence,
            Key::Class(Class::AnonymousAggregates) => &mut self.anonymous_aggregates,
            Key::Backups => &mut self.backups,
        }
    }

    /// What `block` -- the project's `retention`, where it writes one --
    /// leaves out of the keys `kept`, each a choice where it applies (D7): a
    /// class's where the project keeps a kind of it, the backups' where a
    /// pool holds them. The lines that write each at its recommendation,
    /// and the line of the project's file they go after.
    /// Missing whole, the block is proposed after `ends`, the file's last
    /// line; written, each key it leaves out is proposed beneath its last
    /// period, at that period's indentation. `None` where nothing is left out.
    #[must_use]
    pub fn unwritten(block: Option<&Spanned<Self>>, kept: &[Key], ends: u64) -> Option<Unwritten> {
        let keys: Vec<Key> = kept
            .iter()
            .copied()
            .filter(|key| block.is_none_or(|block| block.value.written(*key).is_none()))
            .collect();
        let first = *keys.first()?;
        // The period written last, where the block writes any: the line the
        // proposal goes beneath and the indentation of its keys.
        let last = block.and_then(|block| {
            Key::ALL
                .into_iter()
                .filter_map(|key| block.value.written(key).map(|period| (at(period), key)))
                .max_by_key(|(at, _)| at.line)
        });
        let (field, after, head, indent) = match last {
            None => ("retention".to_owned(), ends, "retention:\n", 2),
            Some((at, key)) => (
                format!("retention.{}", first.key()),
                at.line,
                "",
                usize::try_from(at.column)
                    .unwrap_or_default()
                    .saturating_sub(key.key().len() + 3),
            ),
        };
        let lines: Vec<String> = keys
            .iter()
            .map(|key| {
                format!(
                    "{:indent$}{}: {}d  # {}",
                    "",
                    key.key(),
                    key.recommended(),
                    key.comment()
                )
            })
            .collect();
        Some(Unwritten {
            field,
            after,
            text: format!("{head}{}", lines.join("\n")),
            keys,
        })
    }

    /// The block's periods on their own terms: each class's a whole number
    /// of days from one to [`LONGEST_DAYS`], and the backups' from `every`
    /// -- the days between two backups, the project's `backup.every` -- to
    /// [`LONGEST_DAYS`]: a hub that kept a backup for less than the time to
    /// the next would hold none in between.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] at the first period that is none, in the order of
    /// [`Key::ALL`]: the classes', then the backups'.
    pub fn validate(&self, path: &str, every: u64) -> Result<(), Error> {
        for class in Class::ALL {
            let Some(period) = self.written(Key::Class(class)) else {
                continue;
            };
            if !period
                .value
                .whole_days()
                .is_some_and(|days| (1..=LONGEST_DAYS).contains(&days))
            {
                return Err(crate::error::Invalid {
                    path: path.to_owned(),
                    location: at(period),
                    field: format!("retention.{}", class.key()),
                    problem: format!("not a number of days {} can be kept", class.word()),
                    expected: format!("whole days, from 1d to {LONGEST_DAYS}d: 7d, 90d, 397d"),
                    found: format!("{:?}", period.value.to_string()),
                    remedy: "write it in days; a week is 7d, a year 365d".to_owned(),
                }
                .at());
            }
        }
        if let Some(backups) = &self.backups
            && !backups
                .value
                .whole_days()
                .is_some_and(|days| (every..=LONGEST_DAYS).contains(&days))
        {
            return Err(crate::error::Invalid {
                path: path.to_owned(),
                location: at(backups),
                field: "retention.backups".to_owned(),
                problem: "not a time a hub keeps a backup for".to_owned(),
                expected: format!(
                    "a duration in whole days, from {every}d -- how often a backup is made -- to \
                     {LONGEST_DAYS}d: 30d, 365d"
                ),
                found: format!("{:?}", backups.value.to_string()),
                remedy: "a hub that kept a backup for less than the time to the next would hold \
                         none in between"
                    .to_owned(),
            }
            .at());
        }
        Ok(())
    }
}

/// What a project's `retention` leaves out of the keys that apply to it
/// ([`Retention::unwritten`]): a refusal's proposal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unwritten {
    /// The field the refusal names: `retention` where the block is missing
    /// whole, else the period of the first key it leaves out.
    pub field: String,
    /// The line of the project's file the text goes after.
    pub after: u64,
    /// The lines that write the keys left out, each at its recommendation
    /// with its reason.
    pub text: String,
    /// The keys left out, in the block's order.
    pub keys: Vec<Key>,
}

/// A class's period as the project settled it: whole days, and where the
/// project's file writes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Period {
    /// How many days.
    pub days: u64,
    /// Where the project's file writes it.
    pub at: Location,
}

impl Period {
    /// The period `written`, a whole number of days once the block's check
    /// has passed.
    #[must_use]
    pub fn of(written: &Spanned<Duration>) -> Self {
        Self {
            days: written.value.days(),
            at: at(written),
        }
    }

    /// Whether an item kept since `since` has outlived the period at
    /// `true_now`, both in seconds since 1970, UTC: the one rule every
    /// keeper ages its items by. `true_now` is a true time -- one the time
    /// service has authenticated (decision 0207, the owner's 2026-12-22
    /// "one retention rule on true time") -- never a clock that may have
    /// jumped; an item stamped after it is never outlived.
    #[must_use]
    pub fn outlived(&self, since: i64, true_now: i64) -> bool {
        let period = i64::try_from(self.days)
            .unwrap_or(i64::MAX)
            .saturating_mul(DAY);
        true_now.saturating_sub(since) >= period
    }
}

/// The project's periods, settled: each class's where it applies, read by
/// every keeper and every consumer of a kind of data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Periods {
    /// The personal detail's, where the project keeps personal detail.
    pub personal_detail: Option<Period>,
    /// The security evidence's: always, every machine keeping its journal.
    pub security_evidence: Period,
    /// The anonymous aggregates', where the project keeps them.
    pub anonymous_aggregates: Option<Period>,
    /// The backups' -- how long a hub keeps a backup -- where the block
    /// writes it, which it does where a pool of the project holds its
    /// site's backups: no class, and no kind of data's ([`Periods::of`]
    /// never answers it), but the project's, the same on every machine of
    /// it, so that what a machine says of its hub's copies is said alike.
    pub backups: Option<Period>,
}

impl Periods {
    /// The periods `block` writes for the classes `kept`, every other class
    /// without one, and the backups' where it writes one: `None` while the
    /// block, or the period of a kept class, is missing -- which the
    /// refusal of a missing choice says ([`Retention::unwritten`]) -- or
    /// while the security evidence is not among `kept`, which every project
    /// keeps.
    #[must_use]
    pub fn settled(block: Option<&Retention>, kept: &[Class]) -> Option<Self> {
        let block = block?;
        // A kept class's period, or `None` where the block leaves it out;
        // a class not kept has none.
        let period = |class: Class| {
            if kept.contains(&class) {
                block
                    .written(Key::Class(class))
                    .map(|period| Some(Period::of(period)))
            } else {
                Some(None)
            }
        };
        Some(Self {
            personal_detail: period(Class::PersonalDetail)?,
            security_evidence: period(Class::SecurityEvidence)??,
            anonymous_aggregates: period(Class::AnonymousAggregates)?,
            backups: block.written(Key::Backups).map(Period::of),
        })
    }

    /// The period of `class`, where it applies.
    #[must_use]
    pub fn of(&self, class: Class) -> Option<Period> {
        match class {
            Class::PersonalDetail => self.personal_detail,
            Class::SecurityEvidence => Some(self.security_evidence),
            Class::AnonymousAggregates => self.anonymous_aggregates,
        }
    }

    /// The period of `kind`: its class's.
    #[must_use]
    pub fn of_kind(&self, kind: DataKind) -> Option<Period> {
        self.of(kind.class())
    }

    /// Whether `item`, of `kind`, is still kept at `true_now`: younger than
    /// its class's period, or held by an incident ([`Hold::covers`]). The
    /// one judgement the keeper of `kind` makes when it deletes by age. A
    /// kind is kept apart only where its class applies (D7), so its keeper
    /// always finds a period; a kind kept inside another's store -- the
    /// resolver's refusals in the journal, today -- is aged by that store's
    /// own kind, and nothing asks for it alone. Asked for a kind whose class
    /// has no period, the answer is that nothing keeps it.
    #[must_use]
    pub fn kept(&self, kind: DataKind, item: &Item, true_now: i64, holds: &[Hold]) -> bool {
        self.of_kind(kind)
            .is_some_and(|period| !period.outlived(item.since, true_now))
            || holds.iter().any(|hold| hold.covers(kind, item, true_now))
    }
}

/// An item of data, as a keeper ages it: since when it is kept, and whom
/// it names, where it names somebody.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Item {
    /// Since when, in seconds since 1970, UTC.
    pub since: i64,
    /// The address it names, where it names one.
    pub subject: Option<IpAddr>,
}

/// Whose personal detail a hold freezes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Subjects {
    /// Every client's: an incident whose clients are not yet known.
    Every,
    /// These addresses' alone.
    Addresses(Vec<IpAddr>),
}

/// A legal hold an incident sets (decision 0160): the personal detail it
/// concerns, kept past its class's period until the incident is closed.
///
/// The incident assistant (decision 0083) and containment (decision 0161)
/// set one; a keeper honours every hold through [`Periods::kept`]. Only
/// personal detail is held: the hold's constructor refuses another class,
/// so no hold can claim to keep what it does not ([`Hold::of`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hold {
    incident: String,
    kinds: Vec<DataKind>,
    subjects: Subjects,
    from: i64,
    closed: Option<i64>,
}

atomos_error::error! {
    /// A hold asked for a kind that is not personal detail.
    #[error("{} is {}, not personal detail: a hold freezes personal detail alone (decision 0160)", .0.word(), .0.class().word())]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct NotPersonalDetail(pub DataKind);
}

impl Hold {
    /// A hold for the incident `incident`, open, of `kinds` of `subjects`
    /// kept since `from` (seconds since 1970, UTC).
    ///
    /// # Errors
    ///
    /// [`NotPersonalDetail`] naming the first kind that is not personal
    /// detail.
    pub fn of(
        incident: &str,
        kinds: &[DataKind],
        subjects: Subjects,
        from: i64,
    ) -> Result<Self, NotPersonalDetail> {
        if let Some(kind) = kinds
            .iter()
            .find(|kind| kind.class() != Class::PersonalDetail)
        {
            return Err(NotPersonalDetail(*kind));
        }
        Ok(Self {
            incident: incident.to_owned(),
            kinds: kinds.to_vec(),
            subjects,
            from,
            closed: None,
        })
    }

    /// The incident it is held for.
    #[must_use]
    pub fn incident(&self) -> &str {
        &self.incident
    }

    /// The hold once its incident is closed at `at` (seconds since 1970,
    /// UTC, a true time): from then on it holds nothing, and what it kept
    /// ages by its period again.
    #[must_use]
    pub fn closed(mut self, at: i64) -> Self {
        self.closed = Some(at);
        self
    }

    /// Whether it holds `item` of `kind` at `true_now`: not closed by then,
    /// of that kind, of its subject, and kept since its start.
    #[must_use]
    pub fn covers(&self, kind: DataKind, item: &Item, true_now: i64) -> bool {
        self.closed.is_none_or(|at| true_now < at)
            && self.kinds.contains(&kind)
            && item.since >= self.from
            && match &self.subjects {
                Subjects::Every => true,
                Subjects::Addresses(addresses) => item
                    .subject
                    .is_some_and(|subject| addresses.contains(&subject)),
            }
    }
}

/// What reads a kind of data over a window -- a dashboard, a buffer, a
/// search -- named for its refusal: a feature that needs data longer than
/// its class keeps it is refused (decision 0160).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Consumer {
    /// What it is, as a refusal names it: `the dashboard "flows"`.
    pub name: String,
    /// The kind it reads.
    pub kind: DataKind,
    /// How far back it reads, in days.
    pub days: u64,
    /// The file its window is written in.
    pub path: String,
    /// Its window's field, as the file writes its path.
    pub field: String,
    /// Where the file writes it.
    pub at: Location,
}

/// Every consumer of `consumers` that reads its kind further back than its
/// class keeps it, or reads a kind the project keeps no period for:
/// refused at the consumer's line, naming the consumer, the class and the
/// period (decision 0160).
///
/// # Errors
///
/// [`Error::Invalid`] for the first consumer that outlives its class.
pub fn outlived(consumers: &[Consumer], periods: &Periods) -> Result<(), Error> {
    for consumer in consumers {
        let class = consumer.kind.class();
        let refused = |problem: String, expected: String| {
            Err(crate::error::Invalid {
                path: consumer.path.clone(),
                location: consumer.at,
                field: consumer.field.clone(),
                problem,
                expected,
                found: format!("{}d", consumer.days),
                remedy: format!(
                    "read no further back than {} is kept, or keep it longer in the project's \
                     `retention` ({})",
                    class.word(),
                    crate::warnings::RETENTION_OUTLIVED.id
                ),
            }
            .at())
        };
        match periods.of(class) {
            Some(period) if consumer.days <= period.days => {}
            Some(period) => {
                return refused(
                    format!(
                        "{} reads {} back {} days, and {} is kept {} days (decision 0160)",
                        consumer.name,
                        consumer.kind.word(),
                        consumer.days,
                        class.word(),
                        period.days
                    ),
                    format!("at most {}d, the period of {}", period.days, class.word()),
                );
            }
            None => {
                return refused(
                    format!(
                        "{} reads {}, and the project keeps no period for {} (decision 0160)",
                        consumer.name,
                        consumer.kind.word(),
                        class.word()
                    ),
                    format!("`retention.{}` written in the project's file", class.key()),
                );
            }
        }
    }
    Ok(())
}
