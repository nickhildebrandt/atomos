// SPDX-License-Identifier: Apache-2.0

//! The velocity brake's judgement before an act is logged (decision 0379
//! item 11; the oracle decision 0097 as amended on 2026-12-24 and
//! 2026-12-25, and decision 0418 item 3): a full administrator past a
//! limit logged with the alarm, never refused; anyone else past a limit
//! refused, whoever else would sign beside them; each boundary at its
//! limit.

mod common;

use atomos_brake::class::Class;
use atomos_brake::limits::{Limit, Limits, Scope, Window};
use atomos_register::act::Kind;
use atomos_register::brake::{self, Alarm, Counted, INFRASTRUCTURE_LOCKS, Made, Over, Weighed};
use atomos_register::identity::Subject;
use atomos_register::standing::{Actor, Signers};

use common::{ANNA, BEN, CARLA, key, public};

/// The tests' clock: a day and an hour after the epoch, in milliseconds.
const NOW: u64 = 90_000_000;

/// An act of `class` by `actor`, logged `ago` milliseconds before [`NOW`].
fn made(class: Class, actor: &Actor, ago: u64) -> Made {
    Made {
        logged: NOW - ago,
        class,
        actor: Counted::of(actor),
        weight: 1,
        infrastructure: false,
    }
}

/// `count` locks of devices by `actor`, a minute apart, the last a minute
/// ago.
fn locks(actor: &Actor, count: u64) -> Vec<Made> {
    (1..=count)
        .map(|minute| made(Class::DeviceLocks, actor, minute * 60_000))
        .collect()
}

/// The one signer `actor`, holding `full` or not.
fn signers(actor: Actor, full: bool) -> Signers {
    Signers {
        actor,
        full,
        own: false,
    }
}

/// A lock of an endpoint.
const LOCK: Weighed = Weighed {
    class: Class::DeviceLocks,
    weight: 1,
    infrastructure: false,
};

/// Limits of five an hour and ten a day for one actor's device locks, the
/// project's twice that.
fn limits() -> Limits {
    Limits::default()
        .with(Class::DeviceLocks, Scope::Actor, Limit { hour: 5, day: 10 })
        .with(
            Class::DeviceLocks,
            Scope::Project,
            Limit { hour: 10, day: 20 },
        )
}

/// Verifies: REQ-FLEET-102, decision 0418 item 3, decision 0097. Technique:
/// state transition over the window, boundary at the limit. Oracle:
/// specification.
///
/// An actor without `full`: below half a limit an act passes silently, at
/// half it alerts, at the limit it passes with its alert, and past it it is
/// refused and not logged, the refusal saying that a holder of `full` may
/// do the act under their own signature.
#[test]
fn an_actor_without_full_passes_to_the_limit_and_is_refused_past_it() {
    let carla = Actor::Person(CARLA);
    let lone = signers(carla.clone(), false);
    let said = |count| {
        brake::judged(&locks(&carla, count), &limits(), NOW, &lone, LOCK)
            .map(|alarms| alarms.iter().map(ToString::to_string).collect::<Vec<_>>())
    };
    assert_eq!(said(0), Ok(Vec::new()));
    assert_eq!(
        said(2),
        Ok(vec!["alert device_locks actor hour 3 5".to_owned()])
    );
    let at = said(4).expect("the fifth lock is at the limit");
    assert_eq!(
        at,
        [
            "alert device_locks actor hour 5 5",
            "alert device_locks actor day 5 10",
            "alert device_locks project hour 5 10",
        ]
    );
    let refused =
        brake::judged(&locks(&carla, 5), &limits(), NOW, &lone, LOCK).expect_err("the sixth lock");
    assert_eq!(
        atomos_error::said(&refused),
        "the act would take actor's device_locks count over the hour to 6 of 5 past its limit, \
         and its signer holds no `full`: it is not logged, and a holder of `full` may do it under \
         their own signature (decision 0418)"
    );
    assert!(refused.alarms.iter().any(Alarm::past));
}

/// Verifies: REQ-FLEET-102, decision 0418 item 3, D-20261224-1452. Technique:
/// decision table over who acts past a limit. Oracle: specification.
///
/// Past a limit, the act of a signer without `full` -- an administrator, a
/// device's owner -- is refused, and the same act by a holder of `full` --
/// an administrator, the recovery key, the first administrator -- is
/// logged with its alarm: the holder of `full` does it under their own
/// signature, and nobody releases another's act.
#[test]
fn past_a_limit_a_holder_of_full_acts_with_the_alarm_and_anyone_else_is_refused() {
    let carla = Actor::Person(CARLA);
    let before = locks(&carla, 5);
    for actor in [Actor::Person(CARLA), Actor::Owner(public(&key()))] {
        let own = locks(&actor, 5);
        assert!(
            brake::judged(&own, &limits(), NOW, &signers(actor.clone(), false), LOCK).is_err(),
            "{actor:?}"
        );
    }
    for actor in [
        Actor::Person(ANNA),
        Actor::Recovery,
        Actor::Founder(public(&key())),
    ] {
        let own = locks(&actor, 5);
        let alarms = brake::judged(&own, &limits(), NOW, &signers(actor.clone(), true), LOCK)
            .expect("a holder of `full` is never blocked by a hard limit");
        assert_eq!(
            alarms[0].to_string(),
            "alarm device_locks actor hour 6 5",
            "{actor:?}"
        );
        assert!(alarms.contains(&Alarm {
            over: Over::Class(Class::DeviceLocks, Scope::Actor, Window::Hour),
            with: 6,
            limit: 5,
        }));
    }
    // Carla's six locks refuse her own; Anna's act after them counts
    // Carla's towards the project alone.
    let anna = brake::judged(
        &before,
        &limits(),
        NOW,
        &signers(Actor::Person(ANNA), true),
        LOCK,
    )
    .expect("Anna's act");
    assert!(anna.iter().all(|alarm| !alarm.past()));
}

#[test]
fn a_full_administrator_past_a_limit_is_logged_with_the_alarm_and_never_refused() {
    let anna = Actor::Person(ANNA);
    let alarms = brake::judged(
        &locks(&anna, 30),
        &limits(),
        NOW,
        &signers(anna, true),
        LOCK,
    )
    .expect("a full administrator is never blocked by a hard limit");
    let past: Vec<String> = alarms
        .iter()
        .filter(|alarm| alarm.past())
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        past,
        [
            "alarm device_locks actor hour 31 5",
            "alarm device_locks actor day 31 10",
            "alarm device_locks project hour 31 10",
            "alarm device_locks project day 31 20",
        ]
    );
}

#[test]
fn acts_out_of_a_window_and_of_another_class_count_nothing_and_others_count_for_the_project() {
    let carla = Actor::Person(CARLA);
    let ben = Actor::Person(BEN);
    let mut made_: Vec<Made> = (0..6)
        .map(|_| made(Class::DeviceLocks, &carla, 3_600_000))
        .collect();
    made_.extend((0..6).map(|_| made(Class::Weakenings, &carla, 60_000)));
    // Exactly an hour ago is out of the hour and in the day, and six
    // weakenings are no locks: one lock in the hour, seven in the day.
    let alarms = brake::judged(&made_, &limits(), NOW, &signers(carla.clone(), false), LOCK)
        .expect("within every limit");
    assert_eq!(
        alarms.iter().map(ToString::to_string).collect::<Vec<_>>(),
        ["alert device_locks actor day 7 10"]
    );
    // Ben's locks count towards the project's limit, never towards Carla's.
    let mut bens: Vec<Made> = locks(&ben, 9);
    bens.push(made(Class::DeviceLocks, &carla, 90_000_000));
    let alarms = brake::judged(&bens, &limits(), NOW, &signers(carla, false), LOCK)
        .expect("Carla's first lock in a day");
    assert_eq!(
        alarms.iter().map(ToString::to_string).collect::<Vec<_>>(),
        [
            "alert device_locks project hour 10 10",
            "alert device_locks project day 10 20"
        ]
    );
}

#[test]
fn a_second_infrastructure_machine_locked_in_a_day_by_one_full_key_is_logged_with_its_alarm() {
    let anna = Actor::Person(ANNA);
    let mut before = made(Class::DeviceLocks, &anna, 20 * 3_600_000);
    before.infrastructure = true;
    let router = Weighed {
        infrastructure: true,
        ..LOCK
    };
    let first = brake::judged(&[], &limits(), NOW, &signers(anna.clone(), true), router)
        .expect("the first");
    assert_eq!(first, []);
    let second = brake::judged(
        &[before.clone()],
        &limits(),
        NOW,
        &signers(anna.clone(), true),
        router,
    )
    .expect("the second, never refused");
    assert_eq!(
        second.iter().map(ToString::to_string).collect::<Vec<_>>(),
        [format!(
            "alarm infrastructure_locks actor day 2 {INFRASTRUCTURE_LOCKS}"
        )]
    );
    // Another's, or a day and more ago, is no second.
    before.logged = NOW - 86_400_000;
    let later = brake::judged(&[before], &limits(), NOW, &signers(anna, true), router)
        .expect("a day later");
    assert_eq!(later, []);
}

#[test]
fn each_act_is_counted_in_its_class_and_against_its_actor() {
    use Kind::{
        Admit, Grant, Lift, Lock, Recovery, Release, Removal, Renewal, Revoke, Scope as Scoped,
        Succession, Supersede, Suspend, Unknown, Unlock, Wipe,
    };
    for (kind, subject, class) in [
        (Admit, Subject::Device, Class::DeviceAdmissions),
        (Supersede, Subject::Plane, Class::DeviceAdmissions),
        (Grant, Subject::Administrator, Class::AdministratorGrants),
        (Scoped, Subject::Administrator, Class::AdministratorGrants),
        (Renewal, Subject::Administrator, Class::AdministratorGrants),
        (Recovery, Subject::Administrator, Class::AdministratorGrants),
        (
            Succession,
            Subject::Administrator,
            Class::AdministratorGrants,
        ),
        (
            Removal,
            Subject::Administrator,
            Class::AdministratorRemovals,
        ),
        (
            Suspend,
            Subject::Administrator,
            Class::AdministratorRemovals,
        ),
        (Lock, Subject::Device, Class::DeviceLocks),
        (Revoke, Subject::Foreign, Class::DeviceLocks),
        (Wipe, Subject::Guest, Class::DeviceLocks),
        (Revoke, Subject::Service, Class::CertificateRevocations),
        (Lock, Subject::Authority, Class::CertificateRevocations),
        (Suspend, Subject::Plane, Class::CertificateRevocations),
        (Unlock, Subject::Device, Class::Weakenings),
        (Lift, Subject::Plane, Class::Weakenings),
        (Release, Subject::Administrator, Class::Weakenings),
        (
            Unknown("quarantine".to_owned()),
            Subject::Device,
            Class::Weakenings,
        ),
    ] {
        assert_eq!(
            brake::class_of(&kind, subject),
            class,
            "{kind} of {subject}"
        );
    }
    // Each actor is counted by itself: its own five locks hold it, another's
    // never do.
    let actors = [
        Actor::Person(ANNA),
        Actor::Recovery,
        Actor::Owner(public(&key())),
        Actor::Founder(public(&key())),
    ];
    for actor in &actors {
        let own = locks(actor, 5);
        assert!(
            brake::judged(&own, &limits(), NOW, &signers(actor.clone(), false), LOCK).is_err(),
            "{actor:?}'s sixth"
        );
        for other in actors.iter().filter(|other| *other != actor) {
            assert!(
                brake::judged(&own, &limits(), NOW, &signers(other.clone(), false), LOCK).is_ok(),
                "{other:?} after {actor:?}'s five"
            );
        }
    }
}

#[test]
fn a_refusal_names_the_infrastructure_machines_a_signer_without_full_would_lock_past_one() {
    let carla = Actor::Person(CARLA);
    let mut before = made(Class::DeviceLocks, &carla, 60_000);
    before.infrastructure = true;
    let router = Weighed {
        infrastructure: true,
        ..LOCK
    };
    let refused = brake::judged(&[before], &limits(), NOW, &signers(carla, false), router)
        .expect_err("a second router by a signer without full");
    assert_eq!(
        atomos_error::said(&refused),
        "the act would take the infrastructure machines locked in a day to 2 of 1 past its \
         limit, and its signer holds no `full`: it is not logged, and a holder of `full` may do it \
         under their own signature (decision 0418)"
    );
}
