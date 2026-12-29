// SPDX-License-Identifier: Apache-2.0

//! Conflicts said in decision 0154's kinds (decision 0276 points 6 to 8,
//! the owner's answers CD-F1, CD-F2, CD-F4 and CD-F8 of 2026-12-22;
//! roadmap M3.169): what the one judgement over claims
//! ([`atomos_composition::judge`]) finds between what a person adds and
//! what atomos holds, each finding a [`Conflict`] said as one entry of the
//! catalogue, with its why-path and its ways out.
//!
//! | Outcome | Kind | Entry |
//! |---|---|---|
//! | contradiction | refused, an error (CD-F1 (a)) | [`warnings::CONTRADICTION`] |
//! | displacement | held until acknowledged (CD-F1, CD-F5) | [`warnings::CONFLICT_DISPLACEMENT`] |
//! | unknown | held until acknowledged, never passed as safe | [`warnings::CONFLICT_UNKNOWN`] |
//! | dormant conflict | information, a note (CD-F2 (a)) | [`warnings::CONFLICT_DORMANT`] |
//!
//! A held conflict's subject is the object the outcome befalls, in decision
//! 0275's one spelling (`path:/etc/issue`, `listen:inet:host:udp/53:[::]`,
//! `unit:`, `dbus:`, `control:`), and its facts every pair of objects with
//! both holders, so that its acknowledgement -- the one of decision 0154,
//! bound to the facts' digest (CD-F4 (a): unsigned in the file until the
//! project's ledger holds it as a signed act) -- lapses the day either
//! changes, and never because a line moved.
//!
//! **The why-path** is part of each conflict: each side's holder, where the
//! file says it, and the object it claims, said with the finding by every
//! command that says it (`validate`, `build`) and kept in the build's
//! record ([`Recorded`]); never a command of its own (D-20261227-1912-7).
//!
//! Only conflicts **between** the person and atomos are said here: one of
//! two of the person's own blocks against the other is the configuration's
//! coherence, which `validate`'s checks say with both lines (a nested
//! dataset is no conflict at all), and one between two of atomos's own is
//! atomos's defect, refused as such ([`atomos_composition::Finding::is_atomos_s_defect`]).
//!
//! Two inputs, each judged where it is first known (decision 0276 point 6,
//! 0154's `Known`): the file's claims by `validate`
//! ([`of_the_configuration`]), and what the build's tree shows -- a copy
//! that takes a file a module of atomos writes over, `replaces_atomos`, the
//! person's one stand-down of atomos's file (Q-099) -- by `build`
//! ([`of_the_tree`]).

use atomos_catalogue::{Entry, Kind};
use atomos_composition::{Claim, Claimed, Finding, Liveness, Outcome, Party, Resolution, judge};
use atomos_objects::{Core, NormalPath, Object};
use serde::Serialize;

use crate::error::Location;
use crate::expectations::Origin;
use crate::schema::Config;
use crate::warnings::{self, Warning};

/// One side of a conflict: whose it is, its holder as a person reads it,
/// and where the configuration says it, where it does.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Side {
    /// Whose it is.
    pub party: Party,
    /// Its holder: `the service dns`, `the resolver for lan`.
    pub holder: String,
    /// The field and line that make it, where a line of the configuration
    /// does: the why-path's step in the file.
    pub origin: Option<Origin>,
}

impl Side {
    /// Its holder with where the configuration says it:
    /// `the service dns (services.name, line 12)`.
    #[must_use]
    pub fn said(&self) -> String {
        match &self.origin {
            Some(origin) => {
                let file = if origin.in_project {
                    "the project's file, "
                } else {
                    ""
                };
                let line = origin.line.map_or_default(|line| format!(", line {line}"));
                format!("{} ({file}{}{line})", self.holder, origin.field)
            }
            None => self.holder.clone(),
        }
    }
}

/// One conflict: an outcome between two holders, with every pair of objects
/// at which their claims meet and the ways out (decision 0276 points 6 and
/// 8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conflict {
    /// The outcome.
    pub outcome: Outcome,
    /// The side it befalls: the displaced one, the bounded one, the dormant
    /// one; of a contradiction, the person's.
    pub subject: Side,
    /// The other side.
    pub other: Side,
    /// Each pair of objects at which they meet: the subject's, then the
    /// other's; never empty.
    pub objects: Vec<(Object, Object)>,
    /// The ways out, in the order of [`Resolution`].
    pub resolutions: Vec<Resolution>,
}

impl Conflict {
    /// The conflict `finding` says, each holder's side by `side`: of its
    /// holder, its party and the object it claims in the finding's first
    /// pair -- what tells one opening of a program from another.
    #[must_use]
    pub fn of<H>(finding: &Finding<H>, side: impl Fn(&H, Party, Option<&Object>) -> Side) -> Self {
        let first = finding.objects.first();
        Self {
            outcome: finding.outcome,
            subject: side(
                &finding.subject,
                finding.subject_party,
                first.map(|(subject, _)| subject),
            ),
            other: side(
                &finding.other,
                finding.other_party,
                first.map(|(_, other)| other),
            ),
            objects: finding.objects.iter().cloned().collect(),
            resolutions: finding.resolutions.iter().copied().collect(),
        }
    }

    /// Whether it is between the person and atomos: the one kind of
    /// conflict this module says.
    #[must_use]
    pub fn is_between(&self) -> bool {
        self.subject.party != self.other.party
    }

    /// Its entry of the catalogue, by its outcome (the module's table).
    #[must_use]
    pub const fn entry(&self) -> &'static Entry {
        match self.outcome {
            Outcome::Contradiction => &warnings::CONTRADICTION,
            Outcome::Displacement => &warnings::CONFLICT_DISPLACEMENT,
            Outcome::Unknown => &warnings::CONFLICT_UNKNOWN,
            Outcome::DormantConflict => &warnings::CONFLICT_DORMANT,
        }
    }

    /// The object it befalls: the subject's of its first pair, in decision
    /// 0275's spelling.
    #[must_use]
    pub fn object(&self) -> String {
        self.objects
            .first()
            .map_or_default(|(object, _)| object.to_string())
    }

    /// Which of its entry's findings it is, as its acknowledgement names
    /// it: the object the person's side claims in its first pair, in
    /// decision 0275's spelling -- the addition, of which each is a root
    /// cause of its own, so that two additions that displace one object of
    /// atomos's are two findings, each acknowledged by itself.
    #[must_use]
    pub fn subject(&self) -> String {
        let persons = self.subject.party == Party::Person;
        self.objects
            .first()
            .map_or_default(|(subject, other)| if persons { subject } else { other }.to_string())
    }

    /// What it is raised for, apart from how it is said: its outcome, both
    /// sides' holders and every pair of objects -- never a line, so that a
    /// line added above it lapses no acknowledgement, and a change of either
    /// holder or of what they claim lapses every one.
    #[must_use]
    pub fn facts(&self) -> String {
        let pairs: Vec<String> = self
            .objects
            .iter()
            .map(|(subject, other)| format!("{subject} against {other}"))
            .collect();
        format!(
            "{}; {} {}; {} {}; {}",
            self.outcome.word(),
            self.subject.party.word(),
            self.subject.holder,
            self.other.party.word(),
            self.other.holder,
            pairs.join(", ")
        )
    }

    /// Its why-path: each side's holder, where the file says it, and the
    /// object it claims, for every pair of objects at which they meet.
    #[must_use]
    pub fn why(&self) -> String {
        let pairs: Vec<String> = self
            .objects
            .iter()
            .map(|(subject, other)| {
                format!(
                    "{} claims {subject}, and {} claims {other}",
                    self.subject.said(),
                    self.other.said()
                )
            })
            .collect();
        format!("why: {}", pairs.join("; "))
    }

    /// What it says: what befalls whom, its why-path ([`Conflict::problem`]),
    /// and its ways out ([`Conflict::ways_out`]).
    #[must_use]
    pub fn text(&self) -> String {
        match self.ways_out() {
            Some(ways) => format!("{} -- {ways}", self.problem()),
            None => self.problem(),
        }
    }

    /// What befalls whom, and its why-path: what a refusal of `validate`
    /// says as its problem, the ways out in its help.
    #[must_use]
    pub fn problem(&self) -> String {
        let (subject, other, object) = (&self.subject.holder, &self.other.holder, self.object());
        let what = match (self.outcome, self.subject.party) {
            (Outcome::Contradiction, _) => format!(
                "{subject} and {other} both claim {object}, and only one of the two can hold \
                 it: the order they start in would pick which"
            ),
            (Outcome::Displacement, Party::Atomos) => format!(
                "{other} takes {object} over from {subject}: atomos's component stands down \
                 there, and what atomos does with it no longer holds"
            ),
            (Outcome::Displacement, Party::Person) => {
                format!("{other} takes effect over {subject} at {object}, which is displaced")
            }
            (Outcome::Unknown, _) => format!(
                "{subject} may take {object}, which {other} holds: what it takes is bounded by \
                 what it may do, not derived, and never passed as safe"
            ),
            (Outcome::DormantConflict, _) => format!(
                "{subject} would take {object}, which {other} holds, but nothing runs or \
                 activates it"
            ),
        };
        format!("{what} -- {}", self.why())
    }

    /// Its ways out as a person is told them, `ways out: ...`, or nothing
    /// where it offers none in words.
    #[must_use]
    pub fn ways_out(&self) -> Option<String> {
        let ways: Vec<&str> = self
            .resolutions
            .iter()
            .filter_map(|way| said(*way))
            .collect();
        (!ways.is_empty()).then(|| format!("ways out: {}", ways.join("; ")))
    }

    /// It said as a finding of its entry: held for its facts and about its
    /// object where its entry is held, at the person's line where the
    /// person's side has one.
    #[must_use]
    pub fn warning(&self) -> Warning {
        let entry = self.entry();
        let raised = if entry.kind == Kind::Held {
            Warning::held(entry, self.facts(), self.text()).of(self.subject())
        } else {
            Warning::new(entry, self.text())
        };
        let person = if self.subject.party == Party::Person {
            &self.subject
        } else {
            &self.other
        };
        match &person.origin {
            Some(Origin {
                field,
                line: Some(line),
                column,
                ..
            }) => raised.at(
                field.clone(),
                Location {
                    line: *line,
                    column: column.unwrap_or(1),
                },
            ),
            _ => raised,
        }
    }
}

/// A way out as a person is told it (decision 0276 point 8), where the
/// configuration can take it: none for atomos's component standing down,
/// whose switch for a running component -- a network's `without:`, its
/// `dhcp` run (roadmap M3.172) -- this block does not have, so that no
/// refusal offers a way that is not there; the record keeps it.
const fn said(way: Resolution) -> Option<&'static str> {
    match way {
        Resolution::GiveUp => Some("give the addition up"),
        Resolution::Rebind => {
            Some("configure or bind it so that it claims nothing the other holds")
        }
        Resolution::StandDown => None,
        Resolution::Share => Some("share the object, setting the value the other sets"),
        Resolution::Acknowledge => Some("acknowledge it, with why it is right anyway"),
    }
}

/// Every conflict between the person and atomos among the file's claims
/// (decision 0276 point 6), in the judgement's order.
#[must_use]
pub fn of_the_file(config: &Config) -> Vec<Conflict> {
    crate::coherence::claims::conflicts(config)
        .1
        .into_iter()
        .filter(Conflict::is_between)
        .collect()
}

/// Every finding the file's conflicts raise, as [`crate::warnings::of_the_configuration`]
/// takes them: a contradiction no check of `validate` said by its own words
/// still stops the command, by construction.
#[must_use]
pub fn of_the_configuration(config: &Config) -> Vec<Warning> {
    of_the_file(config)
        .iter()
        .map(|conflict| warnings::of_its_project(config, conflict.warning()))
        .collect()
}

/// A file of atomos's that a copy took over in the build's tree, as the
/// build's run saw it: the person's stand-down of atomos's file
/// (`replaces_atomos`, Q-099; CD-F1 (a)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TakenOver {
    /// The file, in its one spelling: a take-over of no file of the system
    /// is none, and the run refuses it as writing over the file.
    pub path: NormalPath,
    /// The module of atomos that writes it, by its word.
    pub writer: String,
    /// The field and place of the configuration that took it over.
    pub by: Option<(String, Location)>,
}

/// The conflicts of the build's tree: each file a copy took over from
/// atomos, judged by the one judgement -- atomos's claim present in the
/// tree, the copy's taking it over -- so that a file of the locked core is
/// a contradiction, as it is in the file's own judgement.
#[must_use]
pub fn of_the_tree(taken: &[TakenOver]) -> Vec<Conflict> {
    let claims: Vec<Claimed<Side>> = taken
        .iter()
        .flat_map(|over| {
            let object = Object::Path(over.path.clone());
            let atomos = Side {
                party: Party::Atomos,
                holder: format!("atomos's {} module", over.writer),
                origin: None,
            };
            let copy = Side {
                party: Party::Person,
                holder: format!("the copy to {}", over.path),
                origin: over.by.as_ref().map(|(field, at)| Origin {
                    field: field.clone(),
                    line: Some(at.line),
                    column: Some(at.column),
                    in_project: false,
                }),
            };
            [
                Claimed::new(
                    atomos,
                    Party::Atomos,
                    Claim::Exclusive(object.clone()),
                    Liveness::Present,
                ),
                Claimed::new(
                    copy,
                    Party::Person,
                    Claim::Exclusive(object),
                    Liveness::Present,
                )
                .taking_over(),
            ]
        })
        .collect();
    judge(&claims, &Core::atomos())
        .iter()
        .map(|finding| Conflict::of(finding, |side, _, _| side.clone()))
        .collect()
}

/// Every finding the build's tree raises of conflicts ([`of_the_tree`]),
/// weighed by the risk analysis as the configuration's are.
#[must_use]
pub fn of_the_build(config: &Config, taken: &[TakenOver]) -> Vec<Warning> {
    crate::risk::judged(
        config,
        of_the_tree(taken).iter().map(Conflict::warning).collect(),
    )
}

/// One claim as the build's record keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecordedClaim {
    /// Its holder, as a person reads it.
    pub holder: String,
    /// Whose it is: `person` or `atomos`.
    pub party: &'static str,
    /// The object, in decision 0275's spelling.
    pub object: String,
    /// Whether it is exclusive, rather than a contribution to an
    /// aggregate's owner.
    pub exclusive: bool,
    /// How live it is: `present`, `at-boot`, `running`, ...
    pub liveness: &'static str,
}

/// One side of a conflict as the build's record keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecordedSide {
    /// Whose it is.
    pub party: &'static str,
    /// Its holder, with where the configuration says it.
    pub holder: String,
}

/// One conflict as the build's record keeps it: what `doctor`, the
/// publication's plan and the fleet read of it (decision 0276,
/// Consequences).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecordedConflict {
    /// Its outcome.
    pub outcome: &'static str,
    /// The entry it is said as: its finding in the record's `warnings`,
    /// by this identifier and [`RecordedConflict::subject`], carries the
    /// acknowledgement that answers it.
    pub finding: &'static str,
    /// The object it befalls: its finding's subject.
    pub subject: String,
    /// The side it befalls.
    pub held: RecordedSide,
    /// The other side.
    pub other: RecordedSide,
    /// Each pair of objects at which they meet.
    pub objects: Vec<[String; 2]>,
    /// The ways out, by their words.
    pub resolutions: Vec<&'static str>,
}

/// What the build's record keeps of claims and conflicts (decision 0276,
/// Consequences): every claim of the configuration's own judgement, and
/// every conflict between the person and atomos the build said, the
/// tree's among them. Their acknowledgements are their findings' in the
/// record's `warnings`. None of either by default.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct Recorded {
    /// Every claim the configuration makes or atomos makes beside it.
    pub claims: Vec<RecordedClaim>,
    /// Every conflict between the person and atomos.
    pub conflicts: Vec<RecordedConflict>,
}

/// The record of `config`'s claims and conflicts, with those the build's
/// tree showed (`taken`).
#[must_use]
pub fn recorded(config: &Config, taken: &[TakenOver]) -> Recorded {
    let side = |side: &Side| RecordedSide {
        party: side.party.word(),
        holder: side.said(),
    };
    let (claims, conflicts) = crate::coherence::claims::conflicts(config);
    Recorded {
        claims,
        conflicts: conflicts
            .into_iter()
            .filter(Conflict::is_between)
            .chain(of_the_tree(taken))
            .map(|conflict| RecordedConflict {
                outcome: conflict.outcome.word(),
                finding: conflict.entry().id,
                subject: conflict.subject(),
                held: side(&conflict.subject),
                other: side(&conflict.other),
                objects: conflict
                    .objects
                    .iter()
                    .map(|(subject, other)| [subject.to_string(), other.to_string()])
                    .collect(),
                resolutions: conflict.resolutions.iter().map(|way| way.word()).collect(),
            })
            .collect(),
    }
}
