// SPDX-License-Identifier: Apache-2.0

//! The velocity brake's judgement of an act, by the register's writer
//! before it logs it (decision 0379 item 11; [decision 0097] as amended on
//! 2026-12-24 and 2026-12-25), over the register's own entries.
//!
//! Each act is of a class of the brake's catalogue ([`class_of`]) and is
//! counted as 0097 counts: per actor -- a person, never a key -- and for
//! the project, over the sliding hour and day, against the limits the
//! project holds the brake to. At half a limit the act is logged with an
//! alert; past one:
//!
//! | The actor | Past a limit |
//! | --- | --- |
//! | holds `full` (the recovery key and the first administrator do) | logged, with the alarm and the warning: a full administrator is never blocked by a hard limit (D-20261224-1452) |
//! | holds no `full`, a second administrator co-signed | logged, with the alarm |
//! | holds no `full`, alone | refused, until a second administrator co-signs |
//!
//! A `full` administrator's second infrastructure machine locked in one
//! window -- the day's, which holds the hour's -- is logged with the alarm
//! too, never refused. An act counts once, by its id: the register logs no
//! id twice. A revoke of a subject a counted lock restricts already weighs
//! nothing: lock then revoke of one subject counts once. What the
//! authority does because of an act -- a certificate it revokes, a session
//! it ends -- is no act and counts not at all.
//!
//! Two people one of whom granted the other a key in the last day are one
//! pair of eyes (Q-480), whichever of them signed first: the door a key
//! made for itself opens no second pair of eyes. Where an act's four eyes
//! rest on such pairs alone, it is refused here, as only the writer counts
//! over time; the acceptors judge the register's rule of who signs, which
//! reads no clock.
//!
//! [decision 0097]: ../../../docs/decisions/0097-the-velocity-brake.md

use std::fmt;

use atomos_brake::class::Class;
use atomos_brake::limits::{Limits, Scope, Window};

use crate::act::{Kind, Person};
use crate::identity::Subject;
use crate::standing::{Actor, Signers};

/// Who an act is counted against, as the brake keys its counts: a person,
/// the recovery key, a device's owner by key, the first administrator by
/// key.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Counted(String);

impl Counted {
    /// The key `actor` is counted by.
    #[must_use]
    pub fn of(actor: &Actor) -> Self {
        Self(match actor {
            Actor::Person(person) => format!("person {person}"),
            Actor::Recovery => "recovery".to_owned(),
            Actor::Owner(key) | Actor::Founder(key) => format!("key {}", key.fingerprint()),
        })
    }
}

/// An act the register logged, as the brake counts it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Made {
    /// When the writer logged it, in milliseconds since the epoch.
    pub logged: u64,
    /// Its class.
    pub class: Class,
    /// Who it is counted against.
    pub actor: Counted,
    /// What it weighs: one, or nothing for a revoke of a subject a lock
    /// restricts already.
    pub weight: u64,
    /// Whether it locked an infrastructure machine.
    pub infrastructure: bool,
    /// The person it granted a key, where it granted one.
    pub granted: Option<Person>,
    /// The persons who signed it holding the right it needed.
    pub granters: Vec<Person>,
}

/// The class of the brake's catalogue an act of `kind` on a `subject` is
/// counted in.
#[must_use]
pub fn class_of(kind: &Kind, subject: Subject) -> Class {
    match (kind, subject) {
        (Kind::Admit | Kind::Supersede, _) => Class::DeviceAdmissions,
        // A key renewed, as one's own key replaced, and the recovery key
        // named, as an administrator added, are counted with the grants
        // (0097's table of consent).
        (Kind::Grant | Kind::Scope | Kind::Renewal | Kind::Recovery, _) => {
            Class::AdministratorGrants
        }
        (Kind::Removal | Kind::Suspend, Subject::Administrator) => Class::AdministratorRemovals,
        (Kind::Lock | Kind::Revoke | Kind::Wipe, subject) if subject.is_machine() => {
            Class::DeviceLocks
        }
        (Kind::Lock | Kind::Revoke | Kind::Wipe | Kind::Suspend | Kind::Removal, _) => {
            Class::CertificateRevocations
        }
        (Kind::Unlock | Kind::Lift | Kind::Release | Kind::Unknown(_), _) => Class::Weakenings,
    }
}

/// One count of an act at half its limit or past it, as an entry records
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Alarm {
    /// What is counted: a class in a scope over a window, or the actor's
    /// infrastructure machines locked in a day.
    pub over: Over,
    /// The count with the act.
    pub with: u64,
    /// The limit.
    pub limit: u64,
}

impl Alarm {
    /// Whether it is past its limit: an alarm, where at half it is an
    /// alert.
    #[must_use]
    pub fn past(&self) -> bool {
        self.with > self.limit
    }
}

/// What an alarm counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Over {
    /// A class's acts in a scope over a window.
    Class(Class, Scope, Window),
    /// The infrastructure machines one actor locked in a day: one is the
    /// limit.
    InfrastructureLocks,
}

impl fmt::Display for Alarm {
    /// As an entry writes it: `alarm` past its limit, `alert` at half, what
    /// it counts, the count and the limit.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let word = if self.past() { "alarm" } else { "alert" };
        match self.over {
            Over::Class(class, scope, window) => write!(
                formatter,
                "{word} {} {} {} {} {}",
                class.word(),
                scope.word(),
                window.word(),
                self.with,
                self.limit
            ),
            Over::InfrastructureLocks => write!(
                formatter,
                "{word} infrastructure_locks actor day {} {}",
                self.with, self.limit
            ),
        }
    }
}

/// The infrastructure machines one actor locks in a day before a lock
/// alarms.
pub const INFRASTRUCTURE_LOCKS: u64 = 1;

atomos_error::error! {
    /// Why the brake refuses an act.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Braked {
        /// Past a limit, by a signer without `full`, alone.
        #[error(
            "the act would take {} past its limit, and its signer holds no `full`: a second \
             administrator co-signs it, or it is not logged",
            said(alarms)
        )]
        Limit {
            /// The counts past their limits.
            alarms: Vec<Alarm>,
        },
        /// Its four eyes rest on people one of whom granted the other a key in
        /// the last day.
        #[error(
            "the act's second pair of eyes is {person}, whom another of its signers granted a key in \
             the last day, and the door a key made for itself opens no second pair of eyes (Q-480)"
        )]
        Granted {
            /// The signer another signer granted.
            person: Person,
        },
    }
}

/// The counts `alarms` say, as a sentence names them.
fn said(alarms: &[Alarm]) -> String {
    alarms
        .iter()
        .filter(|alarm| alarm.past())
        .map(|alarm| match alarm.over {
            Over::Class(class, scope, window) => format!(
                "{}'s {} count over the {} to {} of {}",
                scope.word(),
                class.word(),
                window.word(),
                alarm.with,
                alarm.limit
            ),
            Over::InfrastructureLocks => format!(
                "the infrastructure machines locked in a day to {} of {}",
                alarm.with, alarm.limit
            ),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// What an act about to be logged is, for the brake: its class, its weight
/// and whether it locks an infrastructure machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Weighed {
    /// Its class.
    pub class: Class,
    /// What it weighs.
    pub weight: u64,
    /// Whether it locks an infrastructure machine.
    pub infrastructure: bool,
}

/// The act signed by `signers`, weighed as `weighed`, judged against the
/// acts the register logged, `made`, and `limits`, at `now` (milliseconds
/// since the epoch): the alerts and alarms it is logged with.
///
/// # Errors
///
/// [`Braked`]: past a limit by a signer without `full` and alone, or four
/// eyes resting on a co-signer the actor granted in the last day.
pub fn judged(
    made: &[Made],
    limits: &Limits,
    now: u64,
    signers: &Signers,
    weighed: Weighed,
) -> Result<Vec<Alarm>, Braked> {
    let actor = Counted::of(&signers.actor);
    let within =
        |made: &Made, window: Window| now.saturating_sub(made.logged) < window.milliseconds();
    // The grants of the last day, each to whom it granted and by whom: two
    // people one of whom granted the other are one pair of eyes, whichever
    // of them signed first.
    let lately: Vec<(Person, &[Person])> = made
        .iter()
        .filter(|made| within(made, Window::Day))
        .filter_map(|made| {
            made.granted
                .map(|granted| (granted, made.granters.as_slice()))
        })
        .collect();
    let linked = |one: Person, other: Person| {
        lately.iter().any(|(granted, granters)| {
            (*granted == other && granters.contains(&one))
                || (*granted == one && granters.contains(&other))
        })
    };
    let cosigners: Vec<Person> = signers
        .cosigners
        .iter()
        .copied()
        .filter(|cosigner| match signers.actor {
            Actor::Person(person) => !linked(person, *cosigner),
            Actor::Recovery | Actor::Owner(_) | Actor::Founder(_) => true,
        })
        .collect();
    let holders = &signers.holders;
    let apart = holders
        .iter()
        .enumerate()
        .any(|(at, one)| holders[at + 1..].iter().any(|other| !linked(*one, *other)));
    if signers.four
        && !apart
        && let Some((person, _)) = lately.iter().find(|(granted, granters)| {
            holders.contains(granted)
                && granters
                    .iter()
                    .any(|granter| granter != granted && holders.contains(granter))
        })
    {
        return Err(Braked::Granted { person: *person });
    }
    let mut alarms = Vec::new();
    for scope in Scope::ALL {
        let limit = limits.of(weighed.class, scope);
        for window in Window::ALL {
            let before: u64 = made
                .iter()
                .filter(|made| made.class == weighed.class && within(made, window))
                .filter(|made| scope == Scope::Project || made.actor == actor)
                .map(|made| made.weight)
                .sum();
            let alarm = Alarm {
                over: Over::Class(weighed.class, scope, window),
                with: before.saturating_add(weighed.weight),
                limit: limit.over(window),
            };
            if alarm.with >= limit.alerting(window) {
                alarms.push(alarm);
            }
        }
    }
    if weighed.infrastructure {
        let before = made
            .iter()
            .filter(|made| made.infrastructure && made.actor == actor && within(made, Window::Day))
            .count() as u64;
        let alarm = Alarm {
            over: Over::InfrastructureLocks,
            with: before + 1,
            limit: INFRASTRUCTURE_LOCKS,
        };
        if alarm.past() {
            alarms.push(alarm);
        }
    }
    let past = alarms.iter().any(Alarm::past);
    if past && !signers.full && cosigners.is_empty() {
        return Err(Braked::Limit { alarms });
    }
    Ok(alarms)
}
