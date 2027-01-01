// SPDX-License-Identifier: Apache-2.0

//! The register's rule of who signs what (decision 0379 item 3), each
//! refusal with a breaker of its own beside the act that passes: the
//! oracle is the decision's item 3 and Q-480, written out as the module's
//! table.

mod common;

use atomos_register::act::{Body, Kind, Role};
use atomos_register::identity::{Id, Subject};
use atomos_register::standing::{Actor, Refusal, Register, Said, Standing};
use atomos_vault::administrator::rights::{Grants, Right};
use atomos_vault::administrator::{PrivateKey, Schemed, Signature};

use common::{
    ANNA, BEN, CARLA, Office, PROJECT, act, admission, at_sites, bare, grant, key, on_project,
    public, signed,
};

/// What the register says of `act` signed by `keys`: refused, and why.
fn refusal(register: &Register, act: atomos_register::act::Act, keys: &[&PrivateKey]) -> Refusal {
    match register.judge(&signed(act, keys)) {
        Ok(signers) => panic!("the act passed, signed by {signers:?}"),
        Err(refusal) => refusal,
    }
}

/// The sentence a refusal says, whole.
fn said(refusal: &Refusal) -> String {
    atomos_error::said(refusal)
}

/// An endpoint device at berlin owned by `owner`, and one at hamburg.
fn endpoints(office: &mut Office, owner: Option<&PrivateKey>) -> (Id, Id) {
    let berlin = office.admit(
        Subject::Device,
        "laptop-1",
        Some("berlin"),
        Role::Endpoint,
        owner,
    );
    let hamburg = office.admit(
        Subject::Device,
        "laptop-2",
        Some("hamburg"),
        Role::Endpoint,
        None,
    );
    (berlin, hamburg)
}

#[test]
fn an_act_no_administrator_signed_is_refused_and_one_an_administrator_signed_is_judged() {
    let mut office = Office::staffed();
    let (laptop, _) = endpoints(&mut office, None);
    let stranger = key();
    let refused = refusal(
        &office.register,
        bare(Kind::Lock, Subject::Device, laptop),
        &[&stranger],
    );
    assert_eq!(
        said(&refused),
        format!(
            "{} is no administrator's key on the register, nor the recovery key, nor the \
             subject's owner's",
            public(&stranger).fingerprint()
        )
    );
    let signers = office
        .register
        .judge(&signed(
            bare(Kind::Lock, Subject::Device, laptop),
            &[&office.carla],
        ))
        .expect("a lock by a holder of `lock` at its site");
    assert_eq!(signers.actor, Actor::Person(CARLA));
    assert!(!signers.full);
    assert_eq!(signers.cosigners, []);
    assert!(!signers.four);
}

#[test]
fn a_signature_over_another_act_or_in_another_namespace_does_not_hold() {
    let mut office = Office::staffed();
    let (laptop, _) = endpoints(&mut office, None);
    // Made over the act, then the act changed: its id.
    let made = signed(bare(Kind::Lock, Subject::Device, laptop), &[&office.anna]);
    let changed_id = atomos_register::act::ActId([9; 32]).to_string();
    let changed = atomos_register::act::read(
        made.text()
            .replacen(&made.act().id.to_string(), &changed_id, 1)
            .as_bytes(),
    )
    .expect("an act, its signature over another");
    let refused = office.register.judge(&changed).expect_err("a changed act");
    assert_eq!(
        said(&refused),
        format!(
            "the signature of {} does not hold over the act in its namespace \
             atomos-register/lock",
            public(&office.anna).fingerprint()
        )
    );
    // Made over the very lines, for an unlock's namespace.
    let lock = bare(Kind::Lock, Subject::Device, laptop)
        .statement()
        .expect("a statement")
        .text();
    let signature = Signature::made(&office.anna, "atomos-register/unlock", lock.as_bytes())
        .expect("a signature");
    let elsewhere =
        atomos_register::act::read(format!("{lock}{}", Schemed::Ed25519(signature)).as_bytes())
            .expect("a lock, signed for an unlock");
    assert!(matches!(
        office.register.judge(&elsewhere),
        Err(Refusal::Forged { namespace, .. }) if namespace == "atomos-register/lock"
    ));
    // A composite signature, which no act takes yet (decision 0452 item
    // 7): the act refused by its scheme, whatever else signed it.
    let by_anna = signed(bare(Kind::Lock, Subject::Device, laptop), &[&office.anna]);
    let statement = by_anna.act().statement().expect("a statement").text();
    let signature = Schemed::Composite(
        atomos_vault::administrator::seed::Seed::generate()
            .expect("a seed")
            .identity()
            .expect("its keys")
            .signing()
            .sign(
                atomos_cryptography::signature::Namespace::Ledger,
                statement.as_bytes(),
            )
            .expect("signed"),
    );
    let composite = atomos_register::act::read(format!("{}{signature}", by_anna.text()).as_bytes())
        .expect("a lock, a composite signature after anna's");
    let refused = office.register.judge(&composite).expect_err("a composite");
    assert_eq!(
        said(&refused),
        "the act carries a composite signature, and an act is signed by an administrator's \
         Ed25519 key"
    );
}

#[test]
fn a_key_that_signs_an_act_twice_is_refused() {
    let mut office = Office::staffed();
    let (laptop, _) = endpoints(&mut office, None);
    let refused = refusal(
        &office.register,
        bare(Kind::Revoke, Subject::Device, laptop),
        &[&office.anna, &office.anna],
    );
    assert_eq!(
        said(&refused),
        format!(
            "{} signed the act twice",
            public(&office.anna).fingerprint()
        )
    );
}

#[test]
fn a_holder_of_lock_locks_where_its_scope_reaches_and_never_revokes() {
    let mut office = Office::staffed();
    let (berlin, hamburg) = endpoints(&mut office, None);
    let refused = refusal(
        &office.register,
        bare(Kind::Lock, Subject::Device, hamburg),
        &[&office.carla],
    );
    assert_eq!(
        said(&refused),
        "lock of a device is signed by one holder of `lock` on laptop-2, `full` or the recovery \
         key, or its owner"
    );
    office.apply(
        bare(Kind::Lock, Subject::Device, berlin),
        &[&office.carla.clone()],
    );
    let refused = refusal(
        &office.register,
        bare(Kind::Revoke, Subject::Device, berlin),
        &[&office.carla],
    );
    assert_eq!(
        said(&refused),
        "revoke of a device is signed by one holder of `full` on laptop-1, `full` or the recovery \
         key"
    );
    office.apply(
        bare(Kind::Revoke, Subject::Device, berlin),
        &[&office.anna.clone()],
    );
    assert_eq!(
        office.register.subject(&berlin).map(|held| held.standing),
        Some(Standing::Revoked)
    );
}

#[test]
fn an_infrastructure_machine_is_locked_by_full_alone_never_by_a_holder_of_lock() {
    let mut office = Office::staffed();
    let router = office.admit(
        Subject::Device,
        "gw",
        Some("berlin"),
        Role::Infrastructure,
        None,
    );
    let refused = refusal(
        &office.register,
        bare(Kind::Lock, Subject::Device, router),
        &[&office.carla],
    );
    assert_eq!(
        said(&refused),
        "lock of a device is signed by one holder of `full` on gw, `full` or the recovery key"
    );
    let signers = office
        .register
        .judge(&signed(
            bare(Kind::Lock, Subject::Device, router),
            &[&office.anna],
        ))
        .expect("one full administrator locks it");
    assert!(signers.full);
}

#[test]
fn an_infrastructure_machine_is_revoked_unlocked_and_wiped_by_four_eyes_of_two_people() {
    let mut office = Office::staffed();
    let router = office.admit(
        Subject::Device,
        "gw",
        Some("berlin"),
        Role::Infrastructure,
        None,
    );
    office.apply(
        bare(Kind::Lock, Subject::Device, router),
        &[&office.anna.clone()],
    );
    for kind in [Kind::Unlock, Kind::Wipe, Kind::Revoke] {
        for alone in [vec![&office.anna], vec![&office.anna, &office.anna_second]] {
            let refused = refusal(
                &office.register,
                bare(kind.clone(), Subject::Device, router),
                &alone,
            );
            assert_eq!(
                said(&refused),
                format!(
                    "{kind} of a device is signed by four eyes: two different people holding \
                     `full` on gw, the lone administrator, or the recovery key"
                )
            );
        }
        let signers = office
            .register
            .judge(&signed(
                bare(kind.clone(), Subject::Device, router),
                &[&office.anna, &office.ben],
            ))
            .expect("four eyes");
        assert!(signers.four);
        assert_eq!(signers.cosigners, [BEN]);
    }
}

#[test]
fn an_unlock_a_lift_and_a_grant_need_two_people_where_two_exist_and_two_keys_of_one_person_are_one()
{
    let mut office = Office::staffed();
    let (laptop, _) = endpoints(&mut office, None);
    office.apply(
        bare(Kind::Lock, Subject::Device, laptop),
        &[&office.carla.clone()],
    );
    // The unlock: four eyes holding `lock` there.
    for alone in [vec![&office.carla], vec![&office.anna, &office.anna_second]] {
        assert!(matches!(
            refusal(
                &office.register,
                bare(Kind::Unlock, Subject::Device, laptop),
                &alone
            ),
            Refusal::Unsigned { .. }
        ));
    }
    office.apply(
        bare(Kind::Unlock, Subject::Device, laptop),
        &[&office.carla.clone(), &office.anna.clone()],
    );
    // The lift.
    office.apply(
        bare(Kind::Revoke, Subject::Device, laptop),
        &[&office.anna.clone()],
    );
    for alone in [vec![&office.anna], vec![&office.anna, &office.anna_second]] {
        assert!(matches!(
            refusal(
                &office.register,
                bare(Kind::Lift, Subject::Device, laptop),
                &alone
            ),
            Refusal::Unsigned { .. }
        ));
    }
    office.apply(
        bare(Kind::Lift, Subject::Device, laptop),
        &[&office.anna.clone(), &office.ben.clone()],
    );
    // A grant: another key of Ben's.
    let third = key();
    for alone in [vec![&office.anna], vec![&office.anna, &office.anna_second]] {
        let act = grant(&office.register, &third, BEN, Grants::full());
        let refused = refusal(&office.register, act, &alone);
        assert_eq!(
            said(&refused),
            "grant of an administrator's key is signed by four eyes: two different people \
             holding `full`, the lone administrator, or the recovery key"
        );
    }
    let act = grant(&office.register, &third, BEN, Grants::full());
    office.apply(act, &[&office.ben.clone(), &office.anna.clone()]);
    assert_eq!(
        office
            .register
            .administrator(&public(&third))
            .map(|held| held.person),
        Some(BEN)
    );
}

#[test]
fn a_lone_administrator_acts_alone_where_four_eyes_are_asked() {
    let mut office = Office::founded();
    let router = {
        let (id, admission) = admission(Subject::Device, "gw", None, Role::Infrastructure, None);
        office.apply(
            act(Kind::Admit, Subject::Device, id, Body::Admission(admission)),
            &[&office.anna.clone()],
        );
        id
    };
    for kind in [
        Kind::Lock,
        Kind::Unlock,
        Kind::Lock,
        Kind::Wipe,
        Kind::Revoke,
        Kind::Lift,
    ] {
        let signers = office
            .register
            .judge(&signed(
                bare(kind.clone(), Subject::Device, router),
                &[&office.anna],
            ))
            .unwrap_or_else(|refusal| {
                panic!(
                    "the lone administrator's {kind}: {}",
                    atomos_error::said(&refusal)
                )
            });
        assert!(
            !signers.four,
            "the lone administrator's eyes are no two people's"
        );
        office.apply(bare(kind, Subject::Device, router), &[&office.anna.clone()]);
    }
    assert_eq!(office.register.persons(), 1);
}

#[test]
fn going_from_one_administrator_to_two_needs_the_recovery_key() {
    let mut office = Office::founded();
    let ben = grant(&office.register, &office.ben, BEN, Grants::full());
    let refused = refusal(&office.register, ben.clone(), &[&office.anna]);
    assert_eq!(
        said(&refused),
        "grant of an administrator's key is signed by the recovery key, as going from one \
         administrator to two needs it (Q-480)"
    );
    // Another key of the one person is the lone administrator's own act.
    let second = grant(&office.register, &office.anna_second, ANNA, Grants::full());
    office.apply(second, &[&office.anna.clone()]);
    let signers = office
        .register
        .judge(&signed(ben, &[&office.recovery]))
        .expect("the recovery key");
    assert_eq!(signers.actor, Actor::Recovery);
    assert!(signers.full);
}

#[test]
fn the_first_administrator_grants_their_own_key_full_and_nothing_less() {
    let recovery = key();
    let register = Register::new(PROJECT);
    let anna = key();
    let lesser = grant(&register, &anna, ANNA, on_project(Right::Lock));
    assert_eq!(
        said(&refusal(&register, lesser, &[&anna])),
        "the first administrator is granted `full`, the owner's, and nothing less"
    );
    let other = key();
    let founding = grant(&register, &anna, ANNA, Grants::full());
    assert!(matches!(
        refusal(&register, founding.clone(), &[&other]),
        Refusal::Stranger { .. }
    ));
    let signers = register
        .judge(&signed(founding.clone(), &[&anna]))
        .expect("their own key");
    assert_eq!(signers.actor, Actor::Founder(public(&anna)));
    assert!(signers.full);
    // The register names no recovery key before an act of its own does: the
    // history replays from the log alone.
    assert!(matches!(
        refusal(&register, founding, &[&recovery]),
        Refusal::Stranger { .. }
    ));
}

#[test]
fn a_wipe_is_only_of_a_subject_under_a_logged_lock() {
    let mut office = Office::staffed();
    let owner = key();
    let (laptop, _) = endpoints(&mut office, Some(&owner));
    let refused = refusal(
        &office.register,
        bare(Kind::Wipe, Subject::Device, laptop),
        &[&office.anna],
    );
    assert_eq!(
        said(&refused),
        format!("{laptop} is admitted, and wipe does not apply to it there")
    );
    office.apply(
        bare(Kind::Lock, Subject::Device, laptop),
        &[&office.carla.clone()],
    );
    let signers = office
        .register
        .judge(&signed(
            bare(Kind::Wipe, Subject::Device, laptop),
            &[&owner],
        ))
        .expect("the owner wipes their own locked device");
    assert_eq!(signers.actor, Actor::Owner(public(&owner)));
    let foreign = office.admit(
        Subject::Foreign,
        "printer",
        Some("berlin"),
        Role::Endpoint,
        None,
    );
    assert_eq!(
        said(&refusal(
            &office.register,
            bare(Kind::Wipe, Subject::Foreign, foreign),
            &[&office.anna]
        )),
        "a foreign device takes no wipe"
    );
}

#[test]
fn an_owner_locks_and_wipes_their_own_device_and_nothing_else() {
    let mut office = Office::staffed();
    let owner = key();
    let (own, other) = endpoints(&mut office, Some(&owner));
    let signers = office
        .register
        .judge(&signed(bare(Kind::Lock, Subject::Device, own), &[&owner]))
        .expect("a self-lock");
    assert_eq!(signers.actor, Actor::Owner(public(&owner)));
    assert!(!signers.full);
    assert!(matches!(
        refusal(
            &office.register,
            bare(Kind::Lock, Subject::Device, other),
            &[&owner]
        ),
        Refusal::Stranger { .. }
    ));
    assert!(matches!(
        refusal(
            &office.register,
            bare(Kind::Revoke, Subject::Device, own),
            &[&owner]
        ),
        Refusal::Unsigned { .. }
    ));
}

#[test]
fn a_kind_this_reader_does_not_know_takes_effect_only_under_full_and_never_on_an_administrator_s_key_or_a_plane_instance()
 {
    let mut office = Office::staffed();
    let (laptop, _) = endpoints(&mut office, None);
    let unknown = || Kind::Unknown("quarantine".to_owned());
    let fields = || Body::Fields(vec![("until".to_owned(), "the next audit".to_owned())]);
    let refused = refusal(
        &office.register,
        act(unknown(), Subject::Device, laptop, fields()),
        &[&office.carla],
    );
    assert_eq!(
        said(&refused),
        "quarantine of a device is signed by one holder of `full` on laptop-1, `full` or the \
         recovery key"
    );
    office.apply(
        act(unknown(), Subject::Device, laptop, fields()),
        &[&office.anna.clone()],
    );
    assert_eq!(
        office.register.subject(&laptop).map(|held| held.standing),
        Some(Standing::Admitted),
        "an act this reader does not know changes nothing it knows"
    );
    let plane = office.admit_by_full(Subject::Plane, "plane-1");
    for (subject, about) in [
        (
            Subject::Administrator,
            office.register.key_id(&public(&office.ben)),
        ),
        (
            Subject::Administrator,
            office.register.key_id(&public(&office.recovery)),
        ),
        (Subject::Plane, plane),
    ] {
        let refused = refusal(
            &office.register,
            act(unknown(), subject, about, fields()),
            &[&office.anna],
        );
        assert_eq!(
            said(&refused),
            format!("{} takes no quarantine", subject.said())
        );
    }
}

#[test]
fn a_suspended_key_signs_nothing_and_its_holder_still_counts_among_the_administrators() {
    let mut office = Office::staffed();
    let (laptop, _) = endpoints(&mut office, None);
    let ben = office.register.key_id(&public(&office.ben));
    // Any full administrator suspends another's key alone.
    office.apply(
        bare(Kind::Suspend, Subject::Administrator, ben),
        &[&office.anna.clone()],
    );
    let refused = refusal(
        &office.register,
        bare(Kind::Lock, Subject::Device, laptop),
        &[&office.ben],
    );
    assert_eq!(
        said(&refused),
        format!(
            "{} is suspended, and a suspended key signs nothing until it is released",
            public(&office.ben).fingerprint()
        )
    );
    // Ben still counts: Anna is no lone administrator, her two keys one pair of eyes.
    assert_eq!(office.register.persons(), 4);
    office.apply(
        bare(Kind::Lock, Subject::Device, laptop),
        &[&office.anna.clone()],
    );
    for alone in [vec![&office.anna], vec![&office.anna, &office.anna_second]] {
        assert!(matches!(
            refusal(
                &office.register,
                bare(Kind::Release, Subject::Administrator, ben),
                &alone
            ),
            Refusal::Unsigned { .. }
        ));
    }
    // The recovery key counts as four eyes.
    office.apply(
        bare(Kind::Release, Subject::Administrator, ben),
        &[&office.recovery.clone()],
    );
    office.apply(
        bare(Kind::Unlock, Subject::Device, laptop),
        &[&office.ben.clone(), &office.anna.clone()],
    );
    // A key not suspended is not released, and a suspended one not suspended again.
    assert!(matches!(
        refusal(
            &office.register,
            bare(Kind::Release, Subject::Administrator, ben),
            &[&office.recovery]
        ),
        Refusal::Standing {
            standing: Said(Some(Standing::Admitted)),
            ..
        }
    ));
}

#[test]
fn any_full_administrator_suspends_a_plane_instance_alone_and_four_eyes_release_and_revoke_it() {
    let mut office = Office::staffed();
    let plane = office.admit_by_full(Subject::Plane, "plane-1");
    assert!(matches!(
        refusal(
            &office.register,
            bare(Kind::Suspend, Subject::Plane, plane),
            &[&office.carla]
        ),
        Refusal::Unsigned { .. }
    ));
    office.apply(
        bare(Kind::Suspend, Subject::Plane, plane),
        &[&office.anna.clone()],
    );
    for kind in [Kind::Release, Kind::Revoke] {
        assert!(matches!(
            refusal(
                &office.register,
                bare(kind.clone(), Subject::Plane, plane),
                &[&office.anna]
            ),
            Refusal::Unsigned { .. }
        ));
    }
    for kind in [Kind::Lock, Kind::Unlock, Kind::Wipe] {
        assert_eq!(
            said(&refusal(
                &office.register,
                bare(kind.clone(), Subject::Plane, plane),
                &[&office.anna]
            )),
            format!("a plane instance takes no {kind}")
        );
    }
    office.apply(
        bare(Kind::Revoke, Subject::Plane, plane),
        &[&office.anna.clone(), &office.ben.clone()],
    );
    assert_eq!(
        office.register.subject(&plane).map(|held| held.standing),
        Some(Standing::Revoked)
    );
    // A device is neither suspended nor released.
    let (laptop, _) = endpoints(&mut office, None);
    assert_eq!(
        said(&refusal(
            &office.register,
            bare(Kind::Suspend, Subject::Device, laptop),
            &[&office.anna]
        )),
        "a device takes no suspend"
    );
}

#[test]
fn a_key_s_own_removal_is_its_own_and_another_s_removal_and_scope_are_four_eyes() {
    let mut office = Office::staffed();
    let carla = office.register.key_id(&public(&office.carla));
    let dora = office.register.key_id(&public(&office.dora));
    // Carla's scope widened: four eyes holding full.
    let wider = act(
        Kind::Scope,
        Subject::Administrator,
        carla,
        Body::Scope(at_sites(Right::Lock, &["berlin", "hamburg"]).into()),
    );
    assert!(matches!(
        refusal(&office.register, wider.clone(), &[&office.anna]),
        Refusal::Unsigned { .. }
    ));
    office.apply(wider, &[&office.anna.clone(), &office.ben.clone()]);
    // Dora's removal by Anna alone: refused; by her own key alone: done.
    assert!(matches!(
        refusal(
            &office.register,
            bare(Kind::Removal, Subject::Administrator, dora),
            &[&office.anna]
        ),
        Refusal::Unsigned { .. }
    ));
    let signers = office
        .register
        .judge(&signed(
            bare(Kind::Removal, Subject::Administrator, dora),
            &[&office.dora],
        ))
        .expect("one's own key removed alone");
    assert!(!signers.four);
    office.apply(
        bare(Kind::Removal, Subject::Administrator, carla),
        &[&office.anna.clone(), &office.ben.clone()],
    );
    assert_eq!(
        office
            .register
            .administrator(&public(&office.carla))
            .map(|held| held.standing),
        Some(Standing::Removed)
    );
    // A removed key signs as a stranger, and is granted again by no grant.
    assert!(matches!(
        refusal(
            &office.register,
            bare(Kind::Removal, Subject::Administrator, dora),
            &[&office.carla]
        ),
        Refusal::Stranger { .. }
    ));
    let again = grant(&office.register, &office.carla, CARLA, Grants::full());
    assert!(matches!(
        refusal(&office.register, again, &[&office.anna, &office.ben]),
        Refusal::Standing {
            standing: Said(Some(Standing::Removed)),
            ..
        }
    ));
    assert_eq!(office.register.persons(), 3);
}

#[test]
fn an_admission_names_its_identity_s_id_and_enrol_admits_where_its_scope_reaches() {
    let mut office = Office::staffed();
    let (id, admitted) = admission(
        Subject::Device,
        "laptop-1",
        Some("berlin"),
        Role::Endpoint,
        None,
    );
    let wrong = Id([7; 32]);
    assert_eq!(
        said(&refusal(
            &office.register,
            act(
                Kind::Admit,
                Subject::Device,
                wrong,
                Body::Admission(admitted.clone())
            ),
            &[&office.dora]
        )),
        format!("the act names {wrong}, and its identity's id is {id}")
    );
    assert!(matches!(
        refusal(
            &office.register,
            act(
                Kind::Admit,
                Subject::Device,
                id,
                Body::Admission(admitted.clone())
            ),
            &[&office.carla]
        ),
        Refusal::Unsigned { .. }
    ));
    office.apply(
        act(
            Kind::Admit,
            Subject::Device,
            id,
            Body::Admission(admitted.clone()),
        ),
        &[&office.dora.clone()],
    );
    assert!(matches!(
        refusal(
            &office.register,
            act(
                Kind::Admit,
                Subject::Device,
                id,
                Body::Admission(admitted.clone())
            ),
            &[&office.dora]
        ),
        Refusal::Standing {
            standing: Said(Some(Standing::Admitted)),
            ..
        }
    ));
    // A plane instance is admitted by `full`, never by `enrol`.
    let (plane, instance) = admission(Subject::Plane, "plane-1", None, Role::Infrastructure, None);
    assert!(matches!(
        refusal(
            &office.register,
            act(
                Kind::Admit,
                Subject::Plane,
                plane,
                Body::Admission(instance)
            ),
            &[&office.dora]
        ),
        Refusal::Unsigned { .. }
    ));
    // An administrator's key is granted, never admitted.
    let ben = office.register.key_id(&public(&office.ben));
    assert_eq!(
        said(&refusal(
            &office.register,
            act(
                Kind::Admit,
                Subject::Administrator,
                ben,
                Body::Admission(admitted)
            ),
            &[&office.anna]
        )),
        "an administrator's key takes no admit"
    );
}

#[test]
fn a_supersession_admits_anew_in_place_of_an_admitted_subject_of_its_own_kind() {
    let mut office = Office::staffed();
    let (laptop, _) = endpoints(&mut office, None);
    let (renewed, admitted) = {
        let (_, mut admitted) = admission(
            Subject::Device,
            "laptop-1",
            Some("berlin"),
            Role::Endpoint,
            None,
        );
        admitted.identity = b"the reinstalled laptop-1".to_vec();
        (
            Id::of(PROJECT, Subject::Device, &admitted.identity),
            admitted,
        )
    };
    let supersession = |supersedes| {
        act(
            Kind::Supersede,
            Subject::Device,
            renewed,
            Body::Supersession {
                supersedes,
                admission: admitted.clone(),
            },
        )
    };
    let printer = office.admit(Subject::Foreign, "printer", None, Role::Endpoint, None);
    assert_eq!(
        said(&refusal(
            &office.register,
            supersession(printer),
            &[&office.dora]
        )),
        format!("{printer} is a foreign device, and a device supersedes only its own kind")
    );
    office.apply(
        bare(Kind::Lock, Subject::Device, laptop),
        &[&office.anna.clone()],
    );
    assert_eq!(
        said(&refusal(
            &office.register,
            supersession(laptop),
            &[&office.dora]
        )),
        format!("{laptop} is locked, and supersede does not apply to it there"),
        "a locked device does not escape its lock by its reinstallation"
    );
    office.apply(
        bare(Kind::Unlock, Subject::Device, laptop),
        &[&office.anna.clone(), &office.ben.clone()],
    );
    office.apply(supersession(laptop), &[&office.dora.clone()]);
    assert_eq!(
        office.register.subject(&laptop).map(|held| held.standing),
        Some(Standing::Superseded)
    );
    let named = office
        .register
        .named("laptop-1", &[Subject::Device])
        .map(|(id, _)| *id);
    assert_eq!(named, Some(renewed));
    assert!(matches!(
        refusal(&office.register, supersession(laptop), &[&office.dora]),
        Refusal::Standing { .. }
    ));
    assert!(matches!(
        refusal(
            &office.register,
            bare(Kind::Lock, Subject::Device, laptop),
            &[&office.anna]
        ),
        Refusal::Standing {
            standing: Said(Some(Standing::Superseded)),
            ..
        }
    ));
}

#[test]
fn an_act_of_another_project_or_whose_id_is_logged_is_refused() {
    let mut office = Office::staffed();
    let (laptop, _) = endpoints(&mut office, None);
    let mut elsewhere = bare(Kind::Lock, Subject::Device, laptop);
    elsewhere.project = "home".to_owned();
    assert_eq!(
        said(&refusal(&office.register, elsewhere, &[&office.anna])),
        "the act is of the project home, and this register is office's"
    );
    let lock = signed(bare(Kind::Lock, Subject::Device, laptop), &[&office.anna]);
    office.register.apply(&lock).expect("the lock");
    assert!(office.register.holds(&lock.act().id));
    let mut unlock = bare(Kind::Unlock, Subject::Device, laptop);
    unlock.id = lock.act().id;
    assert_eq!(
        said(&refusal(
            &office.register,
            unlock,
            &[&office.anna, &office.ben]
        )),
        format!(
            "an act with the id {} is logged already: an act counts once",
            lock.act().id
        )
    );
}

#[test]
fn an_act_whose_kind_its_subject_does_not_take_is_refused() {
    let mut office = Office::staffed();
    let (laptop, _) = endpoints(&mut office, None);
    let ben = office.register.key_id(&public(&office.ben));
    for (kind, subject, about, body, said_) in [
        (
            Kind::Admit,
            Subject::Device,
            laptop,
            Body::Bare,
            "a device takes no admit",
        ),
        (
            Kind::Grant,
            Subject::Device,
            laptop,
            Body::Bare,
            "a device takes no grant",
        ),
        (
            Kind::Removal,
            Subject::Device,
            laptop,
            Body::Bare,
            "a device takes no removal",
        ),
        (
            Kind::Lock,
            Subject::Administrator,
            ben,
            Body::Bare,
            "an administrator's key takes no lock",
        ),
        (
            Kind::Grant,
            Subject::Administrator,
            ben,
            Body::Bare,
            "an administrator's key takes no grant",
        ),
    ] {
        assert_eq!(
            said(&refusal(
                &office.register,
                act(kind, subject, about, body),
                &[&office.anna]
            )),
            said_
        );
    }
    // A grant whose id is not its key's.
    let mut granted = grant(&office.register, &key(), BEN, Grants::full());
    granted.about = ben;
    assert!(matches!(
        refusal(&office.register, granted, &[&office.anna, &office.ben]),
        Refusal::Identity { .. }
    ));
}

/// The decision table of an identity's standings (decision 0379 items 1
/// and 3): from each standing, each act, signed by the recovery key -- every
/// consent at once -- so that only the standing decides.
#[test]
fn an_identity_s_standing_moves_as_the_decision_table_says() {
    use Standing::{Admitted, Locked, Revoked, Superseded, WipeOrdered};
    let kinds = [
        Kind::Lock,
        Kind::Unlock,
        Kind::Revoke,
        Kind::Lift,
        Kind::Wipe,
    ];
    // For each standing, what each act of `kinds` leaves: none where refused.
    let table: [(Standing, [Option<Standing>; 5]); 5] = [
        (Admitted, [Some(Locked), None, Some(Revoked), None, None]),
        (
            Locked,
            [None, Some(Admitted), Some(Revoked), None, Some(WipeOrdered)],
        ),
        (WipeOrdered, [None, None, Some(Revoked), None, None]),
        (Revoked, [None, None, None, Some(Admitted), None]),
        (Superseded, [None, None, None, None, None]),
    ];
    for (from, row) in table {
        for (kind, to) in kinds.iter().zip(row) {
            let mut office = Office::staffed();
            let laptop = reach(&mut office, from);
            let recovery = office.recovery.clone();
            let judged = office.register.apply(&signed(
                bare(kind.clone(), Subject::Device, laptop),
                &[&recovery],
            ));
            let found = office.register.subject(&laptop).map(|held| held.standing);
            if let Some(to) = to {
                assert!(judged.is_ok(), "{kind} from {from}: {judged:?}");
                assert_eq!(found, Some(to), "{kind} from {from}");
            } else {
                assert!(
                    matches!(judged, Err(Refusal::Standing { standing: Said(Some(at)), .. }) if at == from),
                    "{kind} from {from}: {judged:?}"
                );
                assert_eq!(found, Some(from), "a refused act changes nothing");
            }
        }
    }
}

/// A device admitted at berlin and moved to `standing` by the recovery key.
fn reach(office: &mut Office, standing: Standing) -> Id {
    let laptop = office.admit(
        Subject::Device,
        "laptop-1",
        Some("berlin"),
        Role::Endpoint,
        None,
    );
    let recovery = office.recovery.clone();
    let path: &[Kind] = match standing {
        Standing::Locked => &[Kind::Lock],
        Standing::WipeOrdered => &[Kind::Lock, Kind::Wipe],
        Standing::Revoked => &[Kind::Revoke],
        _ => &[],
    };
    for kind in path {
        office.apply(bare(kind.clone(), Subject::Device, laptop), &[&recovery]);
    }
    if standing == Standing::Superseded {
        let (_, mut admitted) = admission(
            Subject::Device,
            "laptop-1",
            Some("berlin"),
            Role::Endpoint,
            None,
        );
        admitted.identity = b"reinstalled".to_vec();
        let renewed = Id::of(PROJECT, Subject::Device, &admitted.identity);
        office.apply(
            act(
                Kind::Supersede,
                Subject::Device,
                renewed,
                Body::Supersession {
                    supersedes: laptop,
                    admission: admitted,
                },
            ),
            &[&recovery],
        );
    }
    laptop
}

#[test]
fn a_standing_and_a_refusal_s_standing_say_themselves_in_words() {
    let words: Vec<String> = [
        Standing::Admitted,
        Standing::Locked,
        Standing::WipeOrdered,
        Standing::Revoked,
        Standing::Suspended,
        Standing::Superseded,
        Standing::Removed,
    ]
    .iter()
    .map(ToString::to_string)
    .collect();
    assert_eq!(
        words,
        [
            "admitted",
            "locked",
            "to be wiped",
            "revoked",
            "suspended",
            "superseded",
            "removed"
        ]
    );
    assert_eq!(Said(None).to_string(), "not on the register");
    let register = Register::new(PROJECT);
    let nobody = Id([3; 32]);
    assert_eq!(
        said(&refusal(
            &register,
            bare(Kind::Lock, Subject::Device, nobody),
            &[&key()]
        )),
        format!("{nobody} is not on the register, and lock does not apply to it there")
    );
    assert_eq!(register.project(), PROJECT);
    assert_eq!(register.subjects().count(), 0);
    assert_eq!(register.administrators().count(), 0);
}

#[test]
fn a_subject_without_a_name_is_reached_only_by_a_right_held_on_the_whole_project() {
    let mut office = Office::staffed();
    let (id, mut nameless) = admission(Subject::Foreign, "printer", None, Role::Endpoint, None);
    nameless.name = None;
    office.apply(
        act(Kind::Admit, Subject::Foreign, id, Body::Admission(nameless)),
        &[&office.dora.clone()],
    );
    assert_eq!(
        said(&refusal(
            &office.register,
            bare(Kind::Lock, Subject::Foreign, id),
            &[&office.carla]
        )),
        "lock of a foreign device is signed by one holder of `lock`, `full` or the recovery key, \
         or its owner"
    );
    office
        .register
        .judge(&signed(
            bare(Kind::Lock, Subject::Foreign, id),
            &[&office.ben],
        ))
        .expect("`full` holds every right everywhere");
}

#[test]
fn an_admission_carried_by_an_act_of_the_other_admitting_kind_is_refused() {
    let office = Office::staffed();
    let (id, admitted) = admission(Subject::Device, "laptop-9", None, Role::Endpoint, None);
    let crossed = [
        act(
            Kind::Admit,
            Subject::Device,
            id,
            Body::Supersession {
                supersedes: Id([1; 32]),
                admission: admitted.clone(),
            },
        ),
        act(
            Kind::Supersede,
            Subject::Device,
            id,
            Body::Admission(admitted),
        ),
    ];
    for (act, kind) in crossed.into_iter().zip(["admit", "supersede"]) {
        assert_eq!(
            said(&refusal(&office.register, act, &[&office.dora])),
            format!("a device takes no {kind}")
        );
    }
}

#[test]
fn every_kind_of_subject_is_named_with_its_article() {
    let said: Vec<&str> = Subject::ALL.iter().map(|kind| kind.said()).collect();
    assert_eq!(
        said,
        [
            "a device",
            "a guest",
            "a foreign device",
            "an administrator's key",
            "a plane instance",
            "an issuing authority",
            "a service's certificate",
            "a key",
        ]
    );
}

#[test]
fn a_name_is_held_by_one_subject_until_a_logged_revoke_frees_it() {
    let mut office = Office::staffed();
    let (laptop, _) = endpoints(&mut office, None);
    let (other, mut second) = {
        let (_, admitted) = admission(Subject::Device, "laptop-1", None, Role::Endpoint, None);
        (admitted.identity.clone(), admitted)
    };
    second.identity = [other, b" again".to_vec()].concat();
    let id = Id::of(PROJECT, Subject::Device, &second.identity);
    let again = || {
        act(
            Kind::Admit,
            Subject::Device,
            id,
            Body::Admission(second.clone()),
        )
    };
    assert_eq!(
        said(&refusal(&office.register, again(), &[&office.dora])),
        format!(
            "the name laptop-1 is held by {laptop}, which is admitted: a name is freed by a \
             logged revoke alone"
        )
    );
    office.apply(
        bare(Kind::Lock, Subject::Device, laptop),
        &[&office.anna.clone()],
    );
    assert!(matches!(
        refusal(&office.register, again(), &[&office.dora]),
        Refusal::Named {
            standing: Standing::Locked,
            ..
        }
    ));
    office.apply(
        bare(Kind::Revoke, Subject::Device, laptop),
        &[&office.anna.clone()],
    );
    // Revoked, it is still found by its name, so that a lift reaches it ...
    assert_eq!(
        office
            .register
            .named("laptop-1", &[Subject::Device])
            .map(|(id, _)| *id),
        Some(laptop)
    );
    office.apply(again(), &[&office.dora.clone()]);
    // ... until another holds the name.
    assert_eq!(
        office
            .register
            .named("laptop-1", &[Subject::Device])
            .map(|(id, _)| *id),
        Some(id)
    );
    assert_eq!(office.register.named("laptop-1", &[Subject::Guest]), None);
    assert_eq!(office.register.named("laptop-3", &[Subject::Device]), None);
    // A lift gives no name back that another holds since.
    assert_eq!(
        said(&refusal(
            &office.register,
            bare(Kind::Lift, Subject::Device, laptop),
            &[&office.anna, &office.ben]
        )),
        format!(
            "the name laptop-1 is held by {id}, which is admitted: a name is freed by a logged \
             revoke alone"
        )
    );
    office.apply(
        bare(Kind::Revoke, Subject::Device, id),
        &[&office.anna.clone()],
    );
    office.apply(
        bare(Kind::Lift, Subject::Device, laptop),
        &[&office.anna.clone(), &office.ben.clone()],
    );
    assert_eq!(
        office
            .register
            .named("laptop-1", &[Subject::Device])
            .map(|(id, _)| *id),
        Some(laptop)
    );
}

#[test]
fn a_supersession_keeps_everything_of_what_it_replaces_but_its_identity() {
    let mut office = Office::staffed();
    let router = office.admit(
        Subject::Device,
        "gw",
        Some("berlin"),
        Role::Infrastructure,
        None,
    );
    // Eve holds `enrol` at hamburg alone.
    let eve = key();
    let grant_ = grant(
        &office.register,
        &eve,
        common::person(5),
        at_sites(Right::Enrol, &["hamburg"]),
    );
    office.apply(grant_, &[&office.anna.clone(), &office.ben.clone()]);
    let dora = office.dora.clone();
    let replacing =
        |name: &str, site: &str, role: Role, owner: Option<&PrivateKey>, class: Option<&str>| {
            let (_, mut admitted) = admission(Subject::Device, name, Some(site), role, owner);
            admitted.class = class.map(str::to_owned);
            admitted.identity = format!(
                "a new identity of {name} at {site} as {role:?}, owned: {}, class {class:?}",
                owner.is_some()
            )
            .into_bytes();
            act(
                Kind::Supersede,
                Subject::Device,
                Id::of(PROJECT, Subject::Device, &admitted.identity),
                Body::Supersession {
                    supersedes: router,
                    admission: admitted,
                },
            )
        };
    for (name, site, role, owner, class) in [
        ("gw", "hamburg", Role::Infrastructure, None, None),
        ("gw", "berlin", Role::Endpoint, None, None),
        ("gw-new", "berlin", Role::Infrastructure, None, None),
        // A key that holds `enrol` alone makes itself no owner, whose key
        // would lock and wipe the router.
        ("gw", "berlin", Role::Infrastructure, Some(&dora), None),
        ("gw", "berlin", Role::Infrastructure, None, Some("routers")),
    ] {
        assert_eq!(
            said(&refusal(
                &office.register,
                replacing(name, site, role, owner, class),
                &[&office.dora]
            )),
            format!(
                "{router} is replaced with its name, its site, its role, its owner and its class: \
                 a supersession gives a subject a new identity and nothing else"
            ),
            "{name} at {site} as {role:?}, owner {}, class {class:?}",
            owner.is_some()
        );
    }
    // Eve's `enrol` at hamburg replaces no machine at berlin.
    assert!(matches!(
        refusal(
            &office.register,
            replacing("gw", "berlin", Role::Infrastructure, None, None),
            &[&eve]
        ),
        Refusal::Unsigned { .. }
    ));
    office.apply(
        replacing("gw", "berlin", Role::Infrastructure, None, None),
        &[&dora],
    );
}

#[test]
fn an_owner_who_is_an_administrator_locks_and_wipes_their_own_device_as_its_owner() {
    let mut office = Office::staffed();
    // Carla holds `lock` at berlin alone, and owns a laptop at hamburg.
    let owned = office.admit(
        Subject::Device,
        "carla-laptop",
        Some("hamburg"),
        Role::Endpoint,
        Some(&office.carla.clone()),
    );
    for kind in [Kind::Lock, Kind::Wipe] {
        office.apply(bare(kind, Subject::Device, owned), &[&office.carla.clone()]);
    }
    assert_eq!(
        office.register.subject(&owned).map(|held| held.standing),
        Some(Standing::WipeOrdered)
    );
}

#[test]
fn a_suspended_key_beside_a_valid_one_is_refused_and_not_passed_over() {
    let mut office = Office::staffed();
    let (laptop, _) = endpoints(&mut office, None);
    office.apply(
        bare(Kind::Lock, Subject::Device, laptop),
        &[&office.anna.clone()],
    );
    let ben = office.register.key_id(&public(&office.ben));
    office.apply(
        bare(Kind::Suspend, Subject::Administrator, ben),
        &[&office.anna.clone()],
    );
    assert_eq!(
        said(&refusal(
            &office.register,
            bare(Kind::Unlock, Subject::Device, laptop),
            &[&office.anna, &office.ben]
        )),
        format!(
            "{} is suspended, and a suspended key signs nothing until it is released",
            public(&office.ben).fingerprint()
        )
    );
}

#[test]
fn a_renewal_is_its_key_s_own_and_anything_beyond_it_is_four_eyes() {
    let mut office = Office::staffed();
    let carla = at_sites(Right::Lock, &["berlin"]);
    let (old, new) = (office.carla.clone(), key());
    // The same person, the same rights, by the key renewed alone (Q-389).
    let same = common::renewal(&office.register, (&old, &new), CARLA, carla.clone());
    let signers = office
        .register
        .judge(&signed(same.clone(), &[&old]))
        .expect("its own key");
    assert!(signers.own);
    // Beyond it: another person, a right more, by the key alone.
    for (person, rights, what) in [
        (ANNA, carla.clone(), "another person"),
        (CARLA, on_project(Right::Lock), "other rights"),
    ] {
        let beyond = common::renewal(&office.register, (&old, &new), person, rights);
        assert_eq!(
            said(&refusal(&office.register, beyond.clone(), &[&old])),
            "renewal of an administrator's key is signed by four eyes: two different people \
             holding `full`, the lone administrator, or the recovery key",
            "{what}"
        );
        let signers = office
            .register
            .judge(&signed(beyond, &[&office.anna, &office.ben]))
            .unwrap_or_else(|refusal| panic!("{what}: {}", atomos_error::said(&refusal)));
        assert!(!signers.own, "{what}");
    }
    // A key that is not on the list renews nothing; nor is the new key one
    // the register names already.
    let stranger = key();
    assert_eq!(
        said(&refusal(
            &office.register,
            common::renewal(&office.register, (&stranger, &new), CARLA, carla.clone()),
            &[&office.anna, &office.ben]
        )),
        format!(
            "{} is not on the register, and renewal does not apply to it there",
            office.register.key_id(&public(&stranger))
        )
    );
    assert!(matches!(
        refusal(
            &office.register,
            common::renewal(&office.register, (&old, &office.dora), CARLA, carla.clone()),
            &[&old]
        ),
        Refusal::Standing { .. }
    ));
    assert_eq!(
        said(&refusal(
            &office.register,
            common::renewal(
                &office.register,
                (&old, &office.recovery),
                CARLA,
                carla.clone()
            ),
            &[&old]
        )),
        format!(
            "{} is a key the register names already, as an administrator's or as the recovery \
             key, and one key is never two pairs of eyes",
            office.register.key_id(&public(&office.recovery))
        )
    );
    office.apply(same, &[&old]);
    assert_eq!(
        office
            .register
            .administrator(&public(&old))
            .map(|administrator| administrator.standing),
        Some(Standing::Removed)
    );
    assert_eq!(
        office
            .register
            .administrator(&public(&new))
            .map(|administrator| (administrator.person, administrator.rights.known().clone())),
        Some((CARLA, carla))
    );
}

#[test]
fn a_key_suspended_or_removed_is_renewed_by_four_eyes_alone() {
    let mut office = Office::staffed();
    let dora = office.register.key_id(&public(&office.dora));
    office.apply(
        bare(Kind::Suspend, Subject::Administrator, dora),
        &[&office.anna.clone()],
    );
    let suspended = common::renewal(
        &office.register,
        (&office.dora, &key()),
        common::DORA,
        on_project(Right::Enrol),
    );
    assert!(matches!(
        refusal(&office.register, suspended.clone(), &[&office.dora]),
        Refusal::Suspended { .. }
    ));
    assert!(
        office
            .register
            .judge(&signed(suspended, &[&office.anna, &office.ben]))
            .is_ok()
    );
    let old = office.carla.clone();
    let carla = office.register.key_id(&public(&old));
    office.apply(bare(Kind::Removal, Subject::Administrator, carla), &[&old]);
    let after = common::renewal(
        &office.register,
        (&old, &key()),
        CARLA,
        at_sites(Right::Lock, &["berlin"]),
    );
    assert!(matches!(
        refusal(&office.register, after.clone(), &[&old]),
        Refusal::Stranger { .. }
    ));
    assert!(
        office
            .register
            .judge(&signed(after, &[&office.anna, &office.ben]))
            .is_ok()
    );
}

#[test]
fn the_recovery_key_is_named_by_four_eyes_or_the_one_before_and_never_as_another_key() {
    let mut office = Office::staffed();
    assert_eq!(office.register.recovery(), Some(&public(&office.recovery)));
    let replacing = key();
    let named = || common::recovery(&office.register, &replacing);
    assert_eq!(
        said(&refusal(&office.register, named(), &[&office.anna])),
        "recovery of an administrator's key is signed by four eyes: two different people \
         holding `full`, the lone administrator, or the recovery key"
    );
    assert!(
        office
            .register
            .judge(&signed(named(), &[&office.anna, &office.ben]))
            .is_ok()
    );
    // Never a key the register names already: the recovery key itself, or
    // an administrator's; and the recovery key is granted to nobody.
    assert!(matches!(
        refusal(
            &office.register,
            common::recovery(&office.register, &office.recovery),
            &[&office.recovery]
        ),
        Refusal::Held { .. }
    ));
    assert!(matches!(
        refusal(
            &office.register,
            common::recovery(&office.register, &office.dora),
            &[&office.recovery]
        ),
        Refusal::Standing { .. }
    ));
    assert!(matches!(
        refusal(
            &office.register,
            grant(&office.register, &office.recovery, CARLA, Grants::full()),
            &[&office.anna, &office.ben]
        ),
        Refusal::Held { .. }
    ));
    // Only an administrator's key's subject takes it.
    let mut misplaced = named();
    misplaced.subject = Subject::Device;
    assert_eq!(
        said(&refusal(&office.register, misplaced, &[&office.recovery])),
        "a device takes no recovery"
    );
    // The one before names its successor alone, and signs nothing after.
    let recovery = office.recovery.clone();
    let successor = named();
    office.apply(successor, &[&recovery]);
    assert_eq!(office.register.recovery(), Some(&public(&replacing)));
    let laptop = office.admit(Subject::Device, "laptop-9", None, Role::Endpoint, None);
    assert!(matches!(
        refusal(
            &office.register,
            bare(Kind::Lock, Subject::Device, laptop),
            &[&recovery]
        ),
        Refusal::Stranger { .. }
    ));
}

/// Verifies: REQ-REVOCATION-34. Technique: state-transition. Oracle:
/// specification (D-20261230-0015-8: revoking an administrator's key is a
/// lock, and a lock never takes the last administrator holding `full`;
/// D-20261230-0015-4: a lock acts at once).
///
/// The keys of the three administrators who hold `full` are locked by
/// their digests one after the other, each by one who stands; the lock of
/// the last one's key is refused, and stays refused with the others
/// locked; and a locked key signs nothing, its own unlock neither.
#[test]
fn a_lock_by_its_digest_never_takes_the_last_administrator_holding_full() {
    let mut office = Office::staffed();
    let locking = |key: &PrivateKey, kind| {
        let digest = atomos_cryptography::digest::standard(
            atomos_cryptography::digest::Standard::OpenSshFingerprint,
            &public(key).blob(),
        );
        let about = Id::of(PROJECT, Subject::Key, &digest);
        (about, act(kind, Subject::Key, about, Body::Digest(digest)))
    };
    let (_, second) = locking(&office.anna_second, Kind::Lock);
    office.apply(second, &[&office.anna.clone()]);
    let (_, anna) = locking(&office.anna, Kind::Lock);
    office.apply(anna, &[&office.ben.clone()]);
    let (about, ben) = locking(&office.ben, Kind::Lock);
    assert!(matches!(
        refusal(&office.register, ben, &[&office.ben]),
        Refusal::LastFull { about: refused } if refused == about
    ));
    assert_eq!(
        office
            .register
            .keys()
            .filter(|(_, keyed)| keyed.standing == Standing::Locked)
            .count(),
        2
    );
    let (_, unlock) = locking(&office.anna, Kind::Unlock);
    assert!(matches!(
        refusal(&office.register, unlock, &[&office.anna]),
        Refusal::KeyLocked { .. }
    ));
}

/// Verifies: REQ-REVOCATION-34. Technique: decision-table. Oracle:
/// specification (L2 of acts-r10 r29 and the module's table: a key is
/// locked and unlocked by its digest by one holder of `lock` on the whole
/// project, or `full` -- decision 0418: no second signature asked --; the
/// act names the id of its digest, as an admission names its identity's).
///
/// A holder of `lock` at a site alone locks and unlocks no key; one on the
/// whole project does, alone; an act whose id is not its digest's, a lock
/// of a key locked and an unlock of a key not locked are each refused; and
/// a key's act carries a digest and nothing else, and is a lock or an
/// unlock: a key is never revoked.
#[test]
fn a_key_is_locked_and_unlocked_by_its_digest_by_one_holder_on_the_whole_project() {
    let mut office = Office::staffed();
    let digest = [0x70; 32];
    let about = Id::of(PROJECT, Subject::Key, &digest);
    let keyed = |kind| act(kind, Subject::Key, about, Body::Digest(digest));
    assert!(matches!(
        refusal(&office.register, keyed(Kind::Lock), &[&office.carla]),
        Refusal::Unsigned { .. }
    ));
    let elsewhere = act(
        Kind::Lock,
        Subject::Key,
        Id::of(PROJECT, Subject::Key, &[0x71; 32]),
        Body::Digest(digest),
    );
    assert!(matches!(
        refusal(&office.register, elsewhere, &[&office.anna]),
        Refusal::Identity { computed, .. } if computed == about
    ));
    assert!(matches!(
        refusal(
            &office.register,
            keyed(Kind::Unlock),
            &[&office.anna, &office.ben]
        ),
        Refusal::Standing { .. }
    ));
    assert!(matches!(
        refusal(
            &office.register,
            bare(Kind::Lock, Subject::Key, about),
            &[&office.anna]
        ),
        Refusal::Inapplicable { .. }
    ));
    assert!(matches!(
        refusal(&office.register, keyed(Kind::Revoke), &[&office.anna]),
        Refusal::Inapplicable { .. }
    ));
    office.apply(keyed(Kind::Lock), &[&office.anna.clone()]);
    let locked = office
        .register
        .keys()
        .map(|(id, keyed)| (*id, keyed.digest, keyed.standing))
        .collect::<Vec<_>>();
    assert_eq!(locked, [(about, digest, Standing::Locked)]);
    assert!(matches!(
        refusal(&office.register, keyed(Kind::Lock), &[&office.anna]),
        Refusal::Standing { .. }
    ));
    assert!(matches!(
        refusal(&office.register, keyed(Kind::Unlock), &[&office.carla]),
        Refusal::Unsigned { .. }
    ));
    office.apply(keyed(Kind::Unlock), &[&office.ben.clone()]);
    assert_eq!(
        office
            .register
            .keys()
            .map(|(_, keyed)| keyed.standing)
            .collect::<Vec<_>>(),
        [Standing::Admitted]
    );
}
