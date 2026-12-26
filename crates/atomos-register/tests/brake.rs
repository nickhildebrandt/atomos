// SPDX-License-Identifier: Apache-2.0

//! The velocity brake's judgement before an act is logged (decision 0379
//! item 11; the oracle decision 0097 as amended on 2026-12-24 and
//! 2026-12-25): a full administrator past a limit logged with the alarm,
//! never refused; anyone else past a limit refused unless a second
//! administrator co-signs; each boundary at its limit.

mod common;

use atomos_brake::class::Class;
use atomos_brake::limits::{Limit, Limits, Scope, Window};
use atomos_register::act::{Kind, Person};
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
        granted: None,
        granters: Vec::new(),
    }
}

/// A grant of a key to `granted` by the persons `granters`, logged `ago`
/// milliseconds before [`NOW`].
fn grant(granters: &[Person], granted: Person, ago: u64) -> Made {
    Made {
        granted: Some(granted),
        granters: granters.to_vec(),
        ..made(Class::AdministratorGrants, &Actor::Person(granters[0]), ago)
    }
}

/// `count` locks of devices by `actor`, a minute apart, the last a minute
/// ago.
fn locks(actor: &Actor, count: u64) -> Vec<Made> {
    (1..=count)
        .map(|minute| made(Class::DeviceLocks, actor, minute * 60_000))
        .collect()
}

/// Signers: `actor`, `full` or not, and `cosigners`, each competent.
fn signers(actor: Actor, full: bool, cosigners: &[Person]) -> Signers {
    let mut holders: Vec<Person> = match actor {
        Actor::Person(person) => vec![person],
        Actor::Recovery | Actor::Owner(_) | Actor::Founder(_) => Vec::new(),
    };
    holders.extend_from_slice(cosigners);
    Signers {
        actor,
        full,
        cosigners: cosigners.to_vec(),
        holders,
        four: false,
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

#[test]
fn an_act_at_its_limit_passes_with_an_alert_and_the_next_one_alone_is_refused() {
    let carla = Actor::Person(CARLA);
    let lone = signers(carla.clone(), false, &[]);
    // Four locks before: the fifth reaches the limit, and alerts.
    let alarms = brake::judged(&locks(&carla, 4), &limits(), NOW, &lone, LOCK)
        .expect("the fifth lock is at the limit");
    assert_eq!(
        alarms.iter().map(ToString::to_string).collect::<Vec<_>>(),
        [
            "alert device_locks actor hour 5 5",
            "alert device_locks actor day 5 10",
            "alert device_locks project hour 5 10",
        ]
    );
    assert!(alarms.iter().all(|alarm| !alarm.past()));
    // Five before: the sixth is past the hour's limit.
    let refused = brake::judged(&locks(&carla, 5), &limits(), NOW, &lone, LOCK)
        .expect_err("the sixth lock alone");
    assert_eq!(
        atomos_error::said(&refused),
        "the act would take actor's device_locks count over the hour to 6 of 5 past its limit, \
         and its signer holds no `full`: a second administrator co-signs it, or it is not logged"
    );
}

#[test]
fn a_co_signed_act_past_a_limit_is_logged_with_its_alarm() {
    let carla = Actor::Person(CARLA);
    let alarms = brake::judged(
        &locks(&carla, 5),
        &limits(),
        NOW,
        &signers(carla, false, &[ANNA]),
        LOCK,
    )
    .expect("co-signed by a second administrator");
    assert!(alarms.contains(&Alarm {
        over: Over::Class(Class::DeviceLocks, Scope::Actor, Window::Hour),
        with: 6,
        limit: 5,
    }));
    assert_eq!(alarms[0].to_string(), "alarm device_locks actor hour 6 5");
    // A device's owner past the limit, with an administrator beside them,
    // is co-signed as well: no grant links an owner's key to anyone.
    let owner = Actor::Owner(public(&key()));
    let before = locks(&owner, 5);
    assert!(
        brake::judged(
            &before,
            &limits(),
            NOW,
            &signers(owner.clone(), false, &[ANNA]),
            LOCK
        )
        .is_ok()
    );
    assert!(
        brake::judged(&before, &limits(), NOW, &signers(owner, false, &[]), LOCK).is_err(),
        "the owner alone"
    );
}

#[test]
fn a_full_administrator_past_a_limit_is_logged_with_the_alarm_and_never_refused() {
    let anna = Actor::Person(ANNA);
    let alarms = brake::judged(
        &locks(&anna, 30),
        &limits(),
        NOW,
        &signers(anna, true, &[]),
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
    let alarms = brake::judged(
        &made_,
        &limits(),
        NOW,
        &signers(carla.clone(), false, &[]),
        LOCK,
    )
    .expect("within every limit");
    assert_eq!(
        alarms.iter().map(ToString::to_string).collect::<Vec<_>>(),
        ["alert device_locks actor day 7 10"]
    );
    // Ben's locks count towards the project's limit, never towards Carla's.
    let mut bens: Vec<Made> = locks(&ben, 9);
    bens.push(made(Class::DeviceLocks, &carla, 90_000_000));
    let alarms = brake::judged(&bens, &limits(), NOW, &signers(carla, false, &[]), LOCK)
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
    let first = brake::judged(
        &[],
        &limits(),
        NOW,
        &signers(anna.clone(), true, &[]),
        router,
    )
    .expect("the first");
    assert_eq!(first, []);
    let second = brake::judged(
        &[before.clone()],
        &limits(),
        NOW,
        &signers(anna.clone(), true, &[]),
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
    let later = brake::judged(&[before], &limits(), NOW, &signers(anna, true, &[]), router)
        .expect("a day later");
    assert_eq!(later, []);
}

#[test]
fn two_people_one_of_whom_granted_the_other_a_key_in_the_last_day_open_no_second_pair_of_eyes() {
    let mut granted = grant(&[ANNA], BEN, 3_600_000);
    let unlock = Weighed {
        class: Class::Weakenings,
        weight: 1,
        infrastructure: false,
    };
    let four = |actor: Person, cosigners: &[Person]| Signers {
        four: true,
        ..signers(Actor::Person(actor), true, cosigners)
    };
    // Whichever of the two signed first.
    for (actor, cosigner) in [(ANNA, BEN), (BEN, ANNA)] {
        let refused = brake::judged(
            &[granted.clone()],
            &limits(),
            NOW,
            &four(actor, &[cosigner]),
            unlock,
        )
        .expect_err("Anna and Ben, whom Anna granted an hour ago");
        assert_eq!(
            atomos_error::said(&refused),
            "the act's second pair of eyes is 02020202020202020202020202020202, whom another of \
             its signers granted a key in the last day, and the door a key made for itself opens \
             no second pair of eyes (Q-480)"
        );
    }
    // A third person, granted by neither, makes a pair apart from them.
    assert_eq!(
        brake::judged(
            &[granted.clone()],
            &limits(),
            NOW,
            &four(BEN, &[ANNA, CARLA]),
            unlock
        ),
        Ok(Vec::new())
    );
    // A grant Anna co-signed links her too, though she signed it second.
    let cosigned = grant(&[CARLA, ANNA], BEN, 60_000);
    assert!(
        brake::judged(&[cosigned], &limits(), NOW, &four(BEN, &[ANNA]), unlock).is_err(),
        "Ben, granted by Carla and Anna, with Anna"
    );
    // A day later, Ben is a second pair of eyes.
    granted.logged = NOW - 86_400_000;
    assert_eq!(
        brake::judged(&[granted], &limits(), NOW, &four(ANNA, &[BEN]), unlock),
        Ok(Vec::new())
    );
}

#[test]
fn a_co_signer_who_granted_the_actor_a_key_in_the_last_day_lifts_no_limit() {
    let carla = Actor::Person(CARLA);
    let mut before = locks(&carla, 5);
    before.push(grant(&[ANNA], CARLA, 120_000));
    let refused = brake::judged(
        &before,
        &limits(),
        NOW,
        &signers(carla.clone(), false, &[ANNA]),
        LOCK,
    )
    .expect_err("Anna granted Carla a minute before");
    assert!(
        matches!(refused, brake::Braked::Limit { .. }),
        "{refused:?}"
    );
    // A grant a day and more ago links them no longer.
    before.pop();
    before.push(grant(&[ANNA], CARLA, 86_400_000));
    assert!(
        brake::judged(
            &before,
            &limits(),
            NOW,
            &signers(carla, false, &[ANNA]),
            LOCK
        )
        .is_ok()
    );
}

#[test]
fn each_act_is_counted_in_its_class_and_against_its_actor() {
    use Kind::{
        Admit, Grant, Lift, Lock, Recovery, Release, Removal, Renewal, Revoke, Scope as Scoped,
        Supersede, Suspend, Unknown, Unlock, Wipe,
    };
    for (kind, subject, class) in [
        (Admit, Subject::Device, Class::DeviceAdmissions),
        (Supersede, Subject::Plane, Class::DeviceAdmissions),
        (Grant, Subject::Administrator, Class::AdministratorGrants),
        (Scoped, Subject::Administrator, Class::AdministratorGrants),
        (Renewal, Subject::Administrator, Class::AdministratorGrants),
        (Recovery, Subject::Administrator, Class::AdministratorGrants),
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
            brake::judged(
                &own,
                &limits(),
                NOW,
                &signers(actor.clone(), false, &[]),
                LOCK
            )
            .is_err(),
            "{actor:?}'s sixth"
        );
        for other in actors.iter().filter(|other| *other != actor) {
            assert!(
                brake::judged(
                    &own,
                    &limits(),
                    NOW,
                    &signers(other.clone(), false, &[]),
                    LOCK
                )
                .is_ok(),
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
    let refused = brake::judged(
        &[before],
        &limits(),
        NOW,
        &signers(carla, false, &[]),
        router,
    )
    .expect_err("a second router by a signer without full");
    assert_eq!(
        atomos_error::said(&refused),
        "the act would take the infrastructure machines locked in a day to 2 of 1 past its \
         limit, and its signer holds no `full`: a second administrator co-signs it, or it is not \
         logged"
    );
}
