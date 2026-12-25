// SPDX-License-Identifier: Apache-2.0

//! The owner's rule of 2026-12-24 14:52 (decision 0097 amended) over real
//! emergencies and over every sequence: no count ever stops an
//! administrator of full rights, everyone else is stopped at the limit, an
//! act past a limit is recorded and stays open until a second
//! administrator acknowledges it, and the closed list of especially
//! critical acts wants four eyes where several administrators are trusted.
//!
//! The emergencies are the four nights of the study brakeurgency (§2): a
//! break-in, a site rebuilt, a burst of repairs and a fleet moved to a new
//! issuing authority, each played with one, two and five administrators,
//! the others unreachable, and the stops counted -- by number, which must
//! be none, and by consent, the second signatures the closed list asks.

use std::collections::BTreeSet;

use atomos_brake::class::Class;
use atomos_brake::clock::{Boot, Reading};
use atomos_brake::critical::Critical;
use atomos_brake::decision::{
    Act, Authority, Consent, Decided, Stage, counted, judged, record, wanted,
};
use atomos_brake::ledger::{Ledger, Outcome, RECOVERY, Record};
use atomos_brake::limits::{Limits, Window};

const MINUTE: u64 = 60_000;
const HOUR: u64 = 60 * MINUTE;

/// A reading `since` milliseconds into one boot, every clock agreeing.
fn at(since: u64) -> Reading {
    Reading {
        wall: 1_766_000_000_000 + i64::try_from(since).expect("small"),
        synchronised: true,
        boot: Some(Boot { id: [3; 16], since }),
        tpm: Some(since),
    }
}

/// What a step asks beyond its count.
#[derive(Clone, Copy)]
enum Asks {
    /// Nothing: counted.
    Count,
    /// What the closed list gives its act.
    List(Critical),
    /// Nothing, and never blocked: a containment, a key suspended.
    Response,
}

/// What a step does to the other administrators.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Others {
    /// Nothing.
    Untouched,
    /// One of them changed -- suspended -- which a project of one has none
    /// of.
    Changed,
    /// One of them removed: the executor trusts one fewer afterwards.
    Removed,
}

/// One step of a night: a statement of one class, `minutes` into it.
struct Step {
    /// When, in minutes from the night's start.
    minutes: u64,
    /// Its class.
    class: Class,
    /// How many objects it touches.
    weight: u64,
    /// What it asks beyond its count.
    asks: Asks,
    /// What it does to the other administrators.
    others: Others,
    /// Whether it is an act of the step before's statement, given by the
    /// same approval.
    joins: bool,
}

/// A counted step.
fn counted_step(minutes: u64, class: Class, weight: u64) -> Step {
    Step {
        minutes,
        class,
        weight,
        asks: Asks::Count,
        others: Others::Untouched,
        joins: false,
    }
}

/// A step on the closed list.
fn critical_step(minutes: u64, critical: Critical, weight: u64) -> Step {
    Step {
        asks: Asks::List(critical),
        ..counted_step(minutes, critical.classes()[0], weight)
    }
}

/// The break-in at night (brakeurgency §2.2): B's key stolen, A answers.
fn break_in() -> Vec<Step> {
    vec![
        Step {
            asks: Asks::Response,
            ..counted_step(0, Class::Containment, 4)
        },
        counted_step(2, Class::DeviceLocks, 10),
        counted_step(4, Class::DeviceLocks, 2),
        // B's key suspended by A alone: a response, as the rule has it --
        // executed on machines once the register of revocations carries it
        // (decision 0097 amended 2026-12-24; not yet built).
        Step {
            asks: Asks::Response,
            others: Others::Changed,
            ..counted_step(5, Class::AdministratorRemovals, 1)
        },
        counted_step(10, Class::CertificateRevocations, 36),
        counted_step(20, Class::SecretChanges, 60),
        counted_step(30, Class::IdentityChanges, 150),
        // v1: a version, B removed for good in it.
        critical_step(40, Critical::Publication, 1),
        Step {
            others: Others::Removed,
            joins: true,
            ..critical_step(40, Critical::AdministratorChanged, 1)
        },
        // v2: the fix.
        critical_step(50, Critical::Publication, 1),
        counted_step(55, Class::ShellAccess, 4),
    ]
}

/// A failed site rebuilt (§2.3).
fn site_rebuilt() -> Vec<Step> {
    vec![
        counted_step(0, Class::DeviceAdmissions, 12),
        counted_step(5, Class::DeviceLocks, 12),
        counted_step(10, Class::CertificateRevocations, 24),
        // The first versions to the twelve new servers, one approval.
        critical_step(20, Critical::Publication, 1),
        counted_step(30, Class::SecretChanges, 25),
        // Six warnings acknowledged while degraded.
        critical_step(40, Critical::ProtectionWeakened, 6),
        counted_step(50, Class::ShellAccess, 12),
    ]
}

/// A burst of repairs (§2.4): seven versions within the hour, and forty
/// fences a bad signal set lifted.
fn repairs() -> Vec<Step> {
    let mut steps: Vec<Step> = (0..7)
        .map(|version| critical_step(version * 8, Critical::Publication, 1))
        .collect();
    steps.push(critical_step(58, Critical::ProtectionWeakened, 40));
    steps
}

/// A whole fleet moved to a new issuing authority (§2.5): five waves of
/// admissions an hour or more apart.
fn fleet_moved() -> Vec<Step> {
    let mut steps = vec![critical_step(0, Critical::CertificateAuthorityChanged, 1)];
    for wave in 0..5 {
        steps.push(counted_step(10 + wave * 65, Class::DeviceAdmissions, 35));
    }
    steps.push(critical_step(340, Critical::Publication, 1));
    steps.push(counted_step(350, Class::CertificateRevocations, 40));
    steps
}

/// What a night came to.
#[derive(Debug, PartialEq, Eq)]
struct Night {
    /// Steps a count stopped.
    by_number: usize,
    /// Steps that waited for a second signature, or the recovery key.
    by_consent: usize,
    /// Steps executed past a limit, each open until acknowledged.
    exceeded: usize,
}

/// `steps` played by `authority` where `trusted` administrators are
/// trusted: a consent given as soon as it is asked -- by a second
/// administrator, or the recovery key where nobody else answers -- and
/// what stopped, counted.
fn played(steps: &[Step], trusted: usize, authority: Authority) -> Night {
    let limits = Limits::default();
    let mut ledger = Ledger::default();
    let mut trusted = trusted;
    let mut night = Night {
        by_number: 0,
        by_consent: 0,
        exceeded: 0,
    };
    for (number, step) in steps.iter().enumerate() {
        if step.others != Others::Untouched && trusted < 2 {
            continue;
        }
        let now = at(step.minutes * MINUTE);
        let consent = match step.asks {
            Asks::Response => Consent::Response,
            Asks::List(critical) => critical.consent(trusted),
            Asks::Count => Consent::Counted,
        };
        let act = Act {
            class: step.class,
            actor: "anna".to_owned(),
            authority,
            weight: step.weight,
            objects: Vec::new(),
            consent,
        };
        let judgement = judged(&ledger, &limits, &now, act);
        let statement = [u8::try_from(number).expect("few"); 32];
        let decided = match judgement.stage {
            Stage::Blocked if consent > Consent::Counted => {
                night.by_consent += usize::from(!step.joins);
                // The approval is given: four eyes where they answer, or
                // the recovery key.
                assert!(
                    wanted(std::slice::from_ref(&judgement)) >= Consent::FourEyes,
                    "{judgement}"
                );
                Decided::Released(vec!["anna".to_owned(), RECOVERY.to_owned()])
            }
            Stage::Blocked => {
                night.by_number += 1;
                Decided::Released(vec!["anna".to_owned(), RECOVERY.to_owned()])
            }
            Stage::Exceeded => {
                night.exceeded += 1;
                Decided::Done
            }
            Stage::Passed | Stage::Alerted => Decided::Done,
        };
        record(
            &mut ledger,
            (statement, std::slice::from_ref(&judgement)),
            &decided,
            now,
        )
        .expect("recorded");
        if step.others == Others::Removed {
            trusted -= 1;
        }
    }
    // Every act past a limit is open until acknowledged.
    let open: BTreeSet<[u8; 32]> = ledger
        .unacknowledged()
        .iter()
        .map(|acted| acted.statement)
        .collect();
    assert_eq!(open.len(), night.exceeded);
    night
}

/// Requirement: the owner, 2026-12-24 14:52 -- in a real emergency no
/// count stops an administrator of full rights, with one, two or five
/// administrators; especially critical acts want a second signature where
/// several are trusted. Technique: scenario testing, the four nights of
/// the study brakeurgency, each with one, two and five administrators.
/// Oracle: the study's walk, recounted under the owner's rule -- no stop by
/// number; by consent, the closed list's.
#[test]
fn four_emergencies_stop_an_owner_by_no_number_with_one_two_or_five_administrators() {
    let nights: [(&str, Vec<Step>, [usize; 3], usize); 4] = [
        // v1 four eyes with two; v1 and v2 with five, as v2 is published
        // when the machines trust one administrator fewer.
        ("break-in", break_in(), [0, 1, 2], 3),
        // The first versions, and the warnings acknowledged.
        ("site rebuilt", site_rebuilt(), [0, 2, 2], 2),
        // Seven versions and the fences lifted.
        ("repairs", repairs(), [0, 8, 8], 0),
        // The issuing authority revoked, and the version of the new anchor.
        ("fleet moved", fleet_moved(), [0, 2, 2], 4),
    ];
    for (name, steps, consents, exceeded) in nights {
        for (trusted, by_consent) in [1, 2, 5].into_iter().zip(consents) {
            let night = played(&steps, trusted, Authority::Full);
            assert_eq!(night.by_number, 0, "{name}, {trusted}: {night:?}");
            assert_eq!(night.by_consent, by_consent, "{name}, {trusted}: {night:?}");
            if trusted >= 2 {
                assert_eq!(night.exceeded, exceeded, "{name}, {trusted}: {night:?}");
            }
        }
        // The same night by anyone else -- a scoped right, a service --
        // is stopped by its counts wherever an owner is alerted.
        let scoped = played(&steps, 5, Authority::Scoped);
        assert_eq!(scoped.exceeded, 0, "{name}: {scoped:?}");
        assert_eq!(scoped.by_number, exceeded, "{name}: {scoped:?}");
    }
}

/// An act of the state machine below.
#[derive(Debug, Clone)]
enum Move {
    /// Acts by an actor: who, of which class, how heavy, wanting what,
    /// after how many minutes.
    Act {
        actor: usize,
        class: usize,
        weight: u64,
        critical: bool,
        minutes: u64,
    },
    /// An acknowledgement of the oldest open statement.
    Acknowledge { minutes: u64 },
}

/// The actors: two owners and one of scoped rights.
const ACTORS: [(&str, Authority); 3] = [
    ("anna", Authority::Full),
    ("ben", Authority::Full),
    ("cleo", Authority::Scoped),
];

fn moves() -> impl proptest::strategy::Strategy<Value = Vec<Move>> {
    use proptest::prelude::*;
    let act = (0usize..3, 0usize..14, 1u64..80, any::<bool>(), 0u64..90).prop_map(
        |(actor, class, weight, critical, minutes)| Move::Act {
            actor,
            class,
            weight,
            critical,
            minutes,
        },
    );
    let acknowledge = (0u64..30).prop_map(|minutes| Move::Acknowledge { minutes });
    proptest::collection::vec(prop_oneof![4 => act, 1 => acknowledge], 1..60)
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Requirement: the owner, 2026-12-24 14:52; REQ-UPDATE-191 -- over
    /// any sequence of acts by owners and by an actor of scoped rights, of
    /// any class, weight and spacing, and of acknowledgements: an owner's
    /// counted act is never blocked, past a limit it is exceeded and
    /// recorded so; anyone else's is blocked exactly where a count is past
    /// its limit; a consent blocks both; what is open is every exceeded
    /// statement not acknowledged since; the counts are the model's.
    /// Technique: state-machine property test against a model. Oracle: the
    /// owner's rule and a reference count.
    #[test]
    fn an_owner_is_never_blocked_by_a_count_and_everything_past_a_limit_stays_open(
        moves in moves(),
    ) {
        let limits = Limits::default();
        let mut ledger = Ledger::default();
        let mut clock = 0u64;
        // The model: each act done, as (when, class, actor, weight).
        let mut done: Vec<(u64, Class, &str, u64)> = Vec::new();
        let mut open: Vec<[u8; 32]> = Vec::new();
        for (number, step) in moves.into_iter().enumerate() {
            let statement = {
                let mut digest = [0u8; 32];
                digest[..8].copy_from_slice(&(number as u64).to_be_bytes());
                digest
            };
            match step {
                Move::Acknowledge { minutes } => {
                    clock += minutes * MINUTE;
                    if let Some(first) = open.first().copied() {
                        ledger.append(at(clock), Record::Acknowledged {
                            statement: first,
                            by: vec!["ben".to_owned()],
                        }).expect("appended");
                        open.remove(0);
                    }
                }
                Move::Act { actor, class, weight, critical, minutes } => {
                    clock += minutes * MINUTE;
                    let now = at(clock);
                    let (name, authority) = ACTORS[actor];
                    let class = Class::ALL[class];
                    let consent = if class.is_response() {
                        Consent::Response
                    } else if critical {
                        Consent::FourEyes
                    } else {
                        Consent::Counted
                    };
                    let judgement = judged(&ledger, &limits, &now, Act {
                        class,
                        actor: name.to_owned(),
                        authority,
                        weight,
                        objects: Vec::new(),
                        consent,
                    });
                    // The reference count, before this act.
                    let within = |window: Window, actor: Option<&str>| -> u64 {
                        done.iter()
                            .filter(|(when, of, by, _)| {
                                *of == class
                                    && actor.is_none_or(|actor| actor == *by)
                                    && clock - when < window.milliseconds()
                            })
                            .map(|(_, _, _, weight)| weight)
                            .sum()
                    };
                    for count in judgement.counts {
                        let whose = match count.scope {
                            atomos_brake::limits::Scope::Actor => Some(name),
                            atomos_brake::limits::Scope::Project => None,
                        };
                        proptest::prop_assert_eq!(count.before, within(count.window, whose));
                        proptest::prop_assert_eq!(
                            count.before,
                            counted(&ledger, class, whose, count.window, &now)
                        );
                    }
                    let past = judgement.past();
                    let expected = match (consent, authority) {
                        (Consent::Response, _) => {
                            proptest::prop_assert!(judgement.stage <= Stage::Alerted);
                            judgement.stage
                        }
                        (Consent::FourEyes | Consent::Recovery, _) => Stage::Blocked,
                        (Consent::Counted, Authority::Full) if past => Stage::Exceeded,
                        (Consent::Counted, Authority::Scoped) if past => Stage::Blocked,
                        (Consent::Counted, _) => {
                            proptest::prop_assert!(judgement.stage <= Stage::Alerted);
                            judgement.stage
                        }
                    };
                    proptest::prop_assert_eq!(judgement.stage, expected);
                    // Blocked: not done, as nobody approves here. Done
                    // otherwise, an exceeded act open.
                    let decided = if judgement.stage == Stage::Blocked {
                        Decided::Blocked
                    } else {
                        Decided::Done
                    };
                    record(&mut ledger, (statement, std::slice::from_ref(&judgement)), &decided, now)
                        .expect("recorded");
                    let outcome = ledger.decided(&statement, class).cloned();
                    match judgement.stage {
                        Stage::Exceeded => {
                            proptest::prop_assert_eq!(outcome, Some(Outcome::Exceeded));
                            open.push(statement);
                        }
                        Stage::Blocked => {
                            proptest::prop_assert!(outcome.as_ref().is_some_and(Outcome::blocked));
                        }
                        Stage::Passed | Stage::Alerted => {
                            proptest::prop_assert!(matches!(
                                outcome,
                                Some(Outcome::Executed | Outcome::Responded)
                            ));
                        }
                    }
                    if judgement.stage != Stage::Blocked {
                        done.push((clock, class, name, weight));
                    }
                }
            }
            let unacknowledged: Vec<[u8; 32]> = ledger
                .unacknowledged()
                .iter()
                .map(|acted| acted.statement)
                .collect();
            proptest::prop_assert_eq!(&unacknowledged, &open);
        }
    }
}

/// Requirement: the owner, 2026-12-24 14:52 -- a single owner's script
/// gone wrong is alerted at its first act past a limit and never stopped,
/// while the same script run under a scoped right stops there. Technique:
/// boundary value analysis at the hour's limit of shells. Oracle: the
/// defaults, 20 an hour.
#[test]
fn a_script_gone_wrong_is_alerted_at_its_first_act_past_the_limit() {
    let limits = Limits::default();
    for (authority, past) in [
        (Authority::Full, Stage::Exceeded),
        (Authority::Scoped, Stage::Blocked),
    ] {
        let mut ledger = Ledger::default();
        let mut stages = Vec::new();
        for shell in 0..22u64 {
            let now = at(shell * MINUTE);
            let judgement = judged(
                &ledger,
                &limits,
                &now,
                Act {
                    class: Class::ShellAccess,
                    actor: "anna".to_owned(),
                    authority,
                    weight: 1,
                    objects: Vec::new(),
                    consent: Consent::Counted,
                },
            );
            stages.push(judgement.stage);
            let decided = if judgement.stage == Stage::Blocked {
                Decided::Blocked
            } else {
                Decided::Done
            };
            record(
                &mut ledger,
                ([u8::try_from(shell).expect("few"); 32], &[judgement]),
                &decided,
                now,
            )
            .expect("recorded");
        }
        // Nine pass, half the limit and on alert, the 21st and 22nd past.
        assert_eq!(stages[..9], [Stage::Passed; 9]);
        assert_eq!(stages[9..20], [Stage::Alerted; 11]);
        assert_eq!(stages[20..], [past; 2], "{authority:?}");
        let counted_now = counted(
            &ledger,
            Class::ShellAccess,
            Some("anna"),
            Window::Hour,
            &at(HOUR - 1),
        );
        assert_eq!(
            counted_now,
            if authority == Authority::Full { 22 } else { 20 }
        );
    }
}
