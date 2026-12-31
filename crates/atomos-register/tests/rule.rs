// SPDX-License-Identifier: Apache-2.0

//! The register's rule of who signs what (decision 0379 item 3 as decision
//! 0418 amends it: every act on its actor's permission alone), each refusal
//! with a breaker of its own beside the act that passes: the oracle is the
//! decision's item 3 as 0418 and the rulings of 2026-12-29 on the recovery
//! key's succession amend it, written out as the module's table.

mod common;

use std::collections::BTreeSet;

use atomos_register::act::{self, Act, Body, Kind, Role};
use atomos_register::identity::{Id, Subject};
use atomos_register::standing::{Actor, Refusal, Register, Said, Standing};
use atomos_vault::administrator::rights::{Grants, Right};
use atomos_vault::administrator::{PrivateKey, Schemed, Signature};
use proptest::prelude::*;

use common::{
    ANNA, BEN, CARLA, DORA, Office, PROJECT, act, admission, at_sites, bare, cosigned_text, grant,
    key, on_project, public, signed, succession,
};

/// What the register says of `act` signed by `keys`: refused, and why.
fn refusal(register: &Register, act: atomos_register::act::Act, keys: &PrivateKey) -> Refusal {
    match register.judge(&signed(act, keys), common::CLOCK) {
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
        &stranger,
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
        .judge(
            &signed(bare(Kind::Lock, Subject::Device, laptop), &office.carla),
            common::CLOCK,
        )
        .expect("a lock by a holder of `lock` at its site");
    assert_eq!(signers.actor, Actor::Person(CARLA));
    assert!(!signers.full);
    assert!(!signers.own);
}

#[test]
fn a_signature_over_another_act_or_in_another_namespace_does_not_hold() {
    let mut office = Office::staffed();
    let (laptop, _) = endpoints(&mut office, None);
    // Made over the act, then the act changed: its id.
    let mut changed = signed(bare(Kind::Lock, Subject::Device, laptop), &office.anna);
    changed.act.id = atomos_register::act::ActId([9; 32]);
    let refused = office
        .register
        .judge(&changed, common::CLOCK)
        .expect_err("a changed act");
    assert_eq!(
        said(&refused),
        format!(
            "the signature of {} does not hold over the act in its namespace \
             atomos-register-lock",
            public(&office.anna).fingerprint()
        )
    );
    // Made over the very lines, for an unlock's namespace.
    let lock = bare(Kind::Lock, Subject::Device, laptop);
    let signature = Signature::made(
        &office.anna,
        "atomos-register-unlock",
        lock.statement().as_bytes(),
    )
    .expect("a signature");
    let elsewhere = atomos_register::act::Signed {
        act: lock,
        signature: Schemed::Ed25519(signature),
    };
    assert!(matches!(
        office.register.judge(&elsewhere, common::CLOCK),
        Err(Refusal::Forged { namespace, .. }) if namespace == "atomos-register-lock"
    ));
}

/// Verifies: REQ-IDENTITY-331, decision 0418 item 2. Technique: decision
/// table over the signatures an act carries. Oracle: specification.
///
/// An act carries its actor's one signature: a second beside it -- another
/// administrator's, of `full` or of the right, or the same key's again -- is
/// refused where the act is read, before any rule is asked; the one alone
/// reads and is judged. The breaker: an act written with two signatures,
/// as a writer of the old form would.
#[test]
fn a_second_signature_beside_the_actor_s_is_refused_where_the_act_is_read() {
    let mut office = Office::staffed();
    let (laptop, _) = endpoints(&mut office, None);
    office.apply(
        bare(Kind::Lock, Subject::Device, laptop),
        &office.carla.clone(),
    );
    let unlock = bare(Kind::Unlock, Subject::Device, laptop);
    for (keys, what) in [
        (vec![&office.anna, &office.ben], "two holders of `full`"),
        (
            vec![&office.carla, &office.anna],
            "a holder of `lock` and one of `full`",
        ),
        (vec![&office.anna, &office.anna], "one key twice"),
        (
            vec![&office.anna, &office.recovery],
            "an administrator and the recovery key",
        ),
    ] {
        let text = cosigned_text(&unlock, &keys);
        let refused = act::read(text.as_bytes()).expect_err(what);
        assert_eq!(
            atomos_error::said(&refused),
            "the act carries 2 signatures, and an act carries 1, its actor's: none makes it no \
             one's act, and no act needs a second administrator's (decision 0418)",
            "{what}"
        );
    }
    let text = cosigned_text(&unlock, &[&office.anna]);
    let read = act::read(text.as_bytes()).expect("one signature");
    let signers = office
        .register
        .judge(&read, common::CLOCK)
        .expect("one holder of `full`");
    assert_eq!(signers.actor, Actor::Person(ANNA));
}

#[test]
fn a_holder_of_lock_locks_where_its_scope_reaches_and_never_revokes() {
    let mut office = Office::staffed();
    let (berlin, hamburg) = endpoints(&mut office, None);
    let refused = refusal(
        &office.register,
        bare(Kind::Lock, Subject::Device, hamburg),
        &office.carla,
    );
    assert_eq!(
        said(&refused),
        "lock of a device is signed by one holder of `lock` on laptop-2, `full` or the recovery \
         key, or its owner"
    );
    office.apply(
        bare(Kind::Lock, Subject::Device, berlin),
        &office.carla.clone(),
    );
    let refused = refusal(
        &office.register,
        bare(Kind::Revoke, Subject::Device, berlin),
        &office.carla,
    );
    assert_eq!(
        said(&refused),
        "revoke of a device is signed by one holder of `full` or the recovery key"
    );
    office.apply(
        bare(Kind::Revoke, Subject::Device, berlin),
        &office.anna.clone(),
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
        &office.carla,
    );
    assert_eq!(
        said(&refused),
        "lock of a device is signed by one holder of `full` or the recovery key"
    );
    let signers = office
        .register
        .judge(
            &signed(bare(Kind::Lock, Subject::Device, router), &office.anna),
            common::CLOCK,
        )
        .expect("one full administrator locks it");
    assert!(signers.full);
}

/// Verifies: REQ-IDENTITY-332, decision 0418 item 1, Q-486 as amended.
/// Technique: decision table. Oracle: specification.
///
/// An infrastructure machine is unlocked, wiped and revoked by one holder
/// of `full` alone; a holder of `lock` there does none of them.
#[test]
fn an_infrastructure_machine_is_revoked_unlocked_and_wiped_by_one_holder_of_full() {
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
        &office.anna.clone(),
    );
    for kind in [Kind::Unlock, Kind::Wipe, Kind::Revoke] {
        let refused = refusal(
            &office.register,
            bare(kind.clone(), Subject::Device, router),
            &office.carla,
        );
        assert_eq!(
            said(&refused),
            format!("{kind} of a device is signed by one holder of `full` or the recovery key")
        );
        let signers = office
            .register
            .judge(
                &signed(bare(kind.clone(), Subject::Device, router), &office.ben),
                common::CLOCK,
            )
            .expect("one holder of `full`");
        assert_eq!(signers.actor, Actor::Person(BEN));
        assert!(signers.full);
    }
}

/// Verifies: REQ-IDENTITY-332, Q-486 as amended (D-20261227-1912; finding
/// standingunlock-1). Technique: decision table. Oracle: specification.
///
/// An endpoint is unlocked by one holder of `full` alone, as an
/// infrastructure machine is: a holder of `lock` where it is placed, who
/// locked it, unlocks it no longer, nor does its owner, who only locks it;
/// two holders of `lock` together are an act with two signatures, refused
/// where it is read. The breaker: the old arm (`lock` holders unlocking an
/// endpoint) turns these rows red.
#[test]
fn an_endpoint_is_unlocked_by_one_holder_of_full_never_by_a_holder_of_lock_or_its_owner() {
    let mut office = Office::staffed();
    let owner = key();
    let (laptop, _) = endpoints(&mut office, Some(&owner));
    office.apply(
        bare(Kind::Lock, Subject::Device, laptop),
        &office.carla.clone(),
    );
    let unlock = || bare(Kind::Unlock, Subject::Device, laptop);
    for (signer, what) in [
        (&office.carla, "a holder of `lock` there"),
        (&owner, "its owner"),
    ] {
        assert_eq!(
            said(&refusal(&office.register, unlock(), signer)),
            "unlock of a device is signed by one holder of `full` or the recovery key",
            "{what}"
        );
    }
    let lockers = key();
    let other = grant(
        &office.register,
        &lockers,
        common::person(6),
        at_sites(Right::Lock, &["berlin"]),
    );
    office.apply(other, &office.anna.clone());
    let both = cosigned_text(&unlock(), &[&office.carla, &lockers]);
    assert!(matches!(
        act::read(both.as_bytes()),
        Err(act::Error::Signed { count: 2 })
    ));
    office.apply(unlock(), &office.ben.clone());
    assert_eq!(
        office.register.subject(&laptop).map(|held| held.standing),
        Some(Standing::Admitted)
    );
}

/// Verifies: REQ-IDENTITY-324, REQ-IDENTITY-333, decision 0418 item 1,
/// D-20261229-2152-18. Technique: partition of the signer. Oracle:
/// specification.
///
/// Another person is granted a key by one holder of `full` alone -- from one
/// administrator to two as from two to three, without the recovery key --
/// and never by the recovery key, which enters an administrator only by a
/// succession; another key of one's own is granted as any.
#[test]
fn a_grant_is_one_holder_of_full_s_and_never_the_recovery_key_s() {
    let mut office = Office::founded();
    let ben = grant(&office.register, &office.ben, BEN, Grants::full());
    assert_eq!(
        said(&refusal(&office.register, ben.clone(), &office.recovery)),
        "grant of an administrator's key is signed by one holder of `full` under their own \
         signature; the recovery key enters an administrator only by a succession, in place of \
         every holder of `full` (D-20261229-2152-18)"
    );
    let second = grant(&office.register, &office.anna_second, ANNA, Grants::full());
    office.apply(second, &office.anna.clone());
    let signers = office
        .register
        .judge(&signed(ben, &office.anna), common::CLOCK)
        .expect("one holder of `full`");
    assert_eq!(signers.actor, Actor::Person(ANNA));
    assert!(signers.full);
}

#[test]
fn the_first_administrator_grants_their_own_key_full_and_nothing_less() {
    let recovery = key();
    let register = Register::new(PROJECT);
    let anna = key();
    let lesser = grant(&register, &anna, ANNA, on_project(Right::Lock));
    assert_eq!(
        said(&refusal(&register, lesser, &anna)),
        "the first administrator is granted `full`, the owner's, and nothing less"
    );
    let other = key();
    let founding = grant(&register, &anna, ANNA, Grants::full());
    assert!(matches!(
        refusal(&register, founding.clone(), &other),
        Refusal::Stranger { .. }
    ));
    let signers = register
        .judge(&signed(founding.clone(), &anna), common::CLOCK)
        .expect("their own key");
    assert_eq!(signers.actor, Actor::Founder(public(&anna)));
    assert!(signers.full);
    // The register names no recovery key before an act of its own does: the
    // history replays from the log alone.
    assert!(matches!(
        refusal(&register, founding, &recovery),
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
        &office.anna,
    );
    assert_eq!(
        said(&refused),
        format!("{laptop} is admitted, and wipe does not apply to it there")
    );
    office.apply(
        bare(Kind::Lock, Subject::Device, laptop),
        &office.carla.clone(),
    );
    let signers = office
        .register
        .judge(
            &signed(bare(Kind::Wipe, Subject::Device, laptop), &owner),
            common::CLOCK,
        )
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
            &office.anna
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
        .judge(
            &signed(bare(Kind::Lock, Subject::Device, own), &owner),
            common::CLOCK,
        )
        .expect("a self-lock");
    assert_eq!(signers.actor, Actor::Owner(public(&owner)));
    assert!(!signers.full);
    assert!(matches!(
        refusal(
            &office.register,
            bare(Kind::Lock, Subject::Device, other),
            &owner
        ),
        Refusal::Stranger { .. }
    ));
    assert!(matches!(
        refusal(
            &office.register,
            bare(Kind::Revoke, Subject::Device, own),
            &owner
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
        &office.carla,
    );
    assert_eq!(
        said(&refused),
        "quarantine of a device is signed by one holder of `full` or the recovery key"
    );
    office.apply(
        act(unknown(), Subject::Device, laptop, fields()),
        &office.anna.clone(),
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
            &office.anna,
        );
        assert_eq!(
            said(&refused),
            format!("{} takes no quarantine", subject.said())
        );
    }
}

/// Verifies: REQ-IDENTITY-332, REQ-IDENTITY-333, D-20261224-1452-2, decision
/// 0418 items 1 and 5. Technique: state transition. Oracle: specification.
///
/// Any holder of `full` suspends another's key alone; the suspended key
/// signs nothing until one holder of `full`, or the recovery key, releases
/// it -- the way back in (0418 item 5); and its holder still counts among
/// the administrators.
#[test]
fn a_suspended_key_signs_nothing_until_one_holder_of_full_or_the_recovery_key_releases_it() {
    let mut office = Office::staffed();
    let (laptop, _) = endpoints(&mut office, None);
    let ben = office.register.key_id(&public(&office.ben));
    office.apply(
        bare(Kind::Suspend, Subject::Administrator, ben),
        &office.anna.clone(),
    );
    let refused = refusal(
        &office.register,
        bare(Kind::Lock, Subject::Device, laptop),
        &office.ben,
    );
    assert_eq!(
        said(&refused),
        format!(
            "{} is suspended, and a suspended key signs nothing until it is released",
            public(&office.ben).fingerprint()
        )
    );
    assert_eq!(office.register.persons(), 4);
    // Ben releases himself never: his key signs nothing.
    assert!(matches!(
        refusal(
            &office.register,
            bare(Kind::Release, Subject::Administrator, ben),
            &office.ben
        ),
        Refusal::Suspended { .. }
    ));
    for releaser in [&office.anna, &office.recovery] {
        let signers = office
            .register
            .judge(
                &signed(bare(Kind::Release, Subject::Administrator, ben), releaser),
                common::CLOCK,
            )
            .expect("one holder of `full`, or the recovery key");
        assert!(signers.full);
    }
    assert!(matches!(
        refusal(
            &office.register,
            bare(Kind::Release, Subject::Administrator, ben),
            &office.carla
        ),
        Refusal::Unsigned { .. }
    ));
    office.apply(
        bare(Kind::Release, Subject::Administrator, ben),
        &office.anna.clone(),
    );
    office.apply(
        bare(Kind::Lock, Subject::Device, laptop),
        &office.ben.clone(),
    );
    // A key not suspended is not released.
    assert!(matches!(
        refusal(
            &office.register,
            bare(Kind::Release, Subject::Administrator, ben),
            &office.anna
        ),
        Refusal::Standing {
            standing: Said(Some(Standing::Admitted)),
            ..
        }
    ));
}

/// Verifies: REQ-IDENTITY-332, D-20261224-1452-2, decision 0418 item 1.
/// Technique: state transition. Oracle: specification.
#[test]
fn one_holder_of_full_suspends_releases_and_revokes_a_plane_instance() {
    let mut office = Office::staffed();
    let plane = office.admit_by_full(Subject::Plane, "plane-1");
    assert!(matches!(
        refusal(
            &office.register,
            bare(Kind::Suspend, Subject::Plane, plane),
            &office.carla
        ),
        Refusal::Unsigned { .. }
    ));
    office.apply(
        bare(Kind::Suspend, Subject::Plane, plane),
        &office.anna.clone(),
    );
    for kind in [Kind::Release, Kind::Revoke] {
        assert!(matches!(
            refusal(
                &office.register,
                bare(kind.clone(), Subject::Plane, plane),
                &office.carla
            ),
            Refusal::Unsigned { .. }
        ));
        office
            .register
            .judge(
                &signed(bare(kind.clone(), Subject::Plane, plane), &office.ben),
                common::CLOCK,
            )
            .expect("one holder of `full`");
    }
    for kind in [Kind::Lock, Kind::Unlock, Kind::Wipe] {
        assert_eq!(
            said(&refusal(
                &office.register,
                bare(kind.clone(), Subject::Plane, plane),
                &office.anna
            )),
            format!("a plane instance takes no {kind}")
        );
    }
    office.apply(
        bare(Kind::Revoke, Subject::Plane, plane),
        &office.anna.clone(),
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
            &office.anna
        )),
        "a device takes no suspend"
    );
}

/// Verifies: REQ-IDENTITY-332, REQ-IDENTITY-333, decision 0418 item 1,
/// D-20261229-2152-18. Technique: partition of the signer. Oracle:
/// specification.
///
/// A key's removal is its own, or one holder of `full`'s -- the recovery
/// key's only where no other holder of `full` stands; a scope is one holder
/// of `full`'s and never the recovery key's, which gives no administrator a
/// right.
#[test]
fn a_removal_is_the_key_s_own_or_one_holder_of_full_s_and_a_scope_one_holder_of_full_s() {
    let mut office = Office::staffed();
    let carla = office.register.key_id(&public(&office.carla));
    let dora = office.register.key_id(&public(&office.dora));
    let wider = act(
        Kind::Scope,
        Subject::Administrator,
        carla,
        Body::Scope(at_sites(Right::Lock, &["berlin", "hamburg"]).into()),
    );
    for (signer, what) in [
        (&office.carla, "her own key"),
        (&office.recovery, "the recovery key"),
    ] {
        assert!(
            matches!(
                refusal(&office.register, wider.clone(), signer),
                Refusal::Unsigned { .. }
            ),
            "{what}"
        );
    }
    office.apply(wider, &office.ben.clone());
    for remover in [&office.dora, &office.anna] {
        let signers = office
            .register
            .judge(
                &signed(bare(Kind::Removal, Subject::Administrator, dora), remover),
                common::CLOCK,
            )
            .expect("its own key, or one holder of `full`");
        assert_eq!(signers.own, public(remover) == public(&office.dora));
    }
    assert!(matches!(
        refusal(
            &office.register,
            bare(Kind::Removal, Subject::Administrator, dora),
            &office.recovery
        ),
        Refusal::Living { .. }
    ));
    assert!(matches!(
        refusal(
            &office.register,
            bare(Kind::Removal, Subject::Administrator, dora),
            &office.carla
        ),
        Refusal::Unsigned { .. }
    ));
    office.apply(
        bare(Kind::Removal, Subject::Administrator, carla),
        &office.anna.clone(),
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
            &office.carla
        ),
        Refusal::Stranger { .. }
    ));
    let again = grant(&office.register, &office.carla, CARLA, Grants::full());
    assert!(matches!(
        refusal(&office.register, again, &office.anna),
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
            &office.dora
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
            &office.carla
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
        &office.dora.clone(),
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
            &office.dora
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
            &office.dora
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
            &office.anna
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
            &office.dora
        )),
        format!("{printer} is a foreign device, and a device supersedes only its own kind")
    );
    office.apply(
        bare(Kind::Lock, Subject::Device, laptop),
        &office.anna.clone(),
    );
    assert_eq!(
        said(&refusal(
            &office.register,
            supersession(laptop),
            &office.dora
        )),
        format!("{laptop} is locked, and supersede does not apply to it there"),
        "a locked device does not escape its lock by its reinstallation"
    );
    office.apply(
        bare(Kind::Unlock, Subject::Device, laptop),
        &office.anna.clone(),
    );
    office.apply(supersession(laptop), &office.dora.clone());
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
        refusal(&office.register, supersession(laptop), &office.dora),
        Refusal::Standing { .. }
    ));
    assert!(matches!(
        refusal(
            &office.register,
            bare(Kind::Lock, Subject::Device, laptop),
            &office.anna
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
        said(&refusal(&office.register, elsewhere, &office.anna)),
        "the act is of the project home, and this register is office's"
    );
    let lock = signed(bare(Kind::Lock, Subject::Device, laptop), &office.anna);
    office
        .register
        .apply(&lock, common::CLOCK)
        .expect("the lock");
    assert!(office.register.holds(&lock.act.id));
    let mut unlock = bare(Kind::Unlock, Subject::Device, laptop);
    unlock.id = lock.act.id;
    assert_eq!(
        said(&refusal(&office.register, unlock, &office.anna)),
        format!(
            "an act with the id {} is logged already: an act counts once",
            lock.act.id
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
                &office.anna
            )),
            said_
        );
    }
    // A grant whose id is not its key's.
    let mut granted = grant(&office.register, &key(), BEN, Grants::full());
    granted.about = ben;
    assert!(matches!(
        refusal(&office.register, granted, &office.anna),
        Refusal::Identity { .. }
    ));
}

/// The decision table of an identity's standings (decision 0379 items 1
/// and 3): from each standing, each act, signed by the recovery key -- every
/// consent at once -- so that only the standing decides.
#[test]
fn an_identity_s_standing_moves_as_the_decision_table_says() {
    use Standing::{Admitted, Locked, Revoked, Superseded, Wiped};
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
            [None, Some(Admitted), Some(Revoked), None, Some(Wiped)],
        ),
        (Wiped, [None, None, Some(Revoked), None, None]),
        (Revoked, [None, None, None, Some(Admitted), None]),
        (Superseded, [None, None, None, None, None]),
    ];
    for (from, row) in table {
        for (kind, to) in kinds.iter().zip(row) {
            let mut office = Office::staffed();
            let laptop = reach(&mut office, from);
            let recovery = office.recovery.clone();
            let judged = office.register.apply(
                &signed(bare(kind.clone(), Subject::Device, laptop), &recovery),
                common::CLOCK,
            );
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
        Standing::Wiped => &[Kind::Lock, Kind::Wipe],
        Standing::Revoked => &[Kind::Revoke],
        _ => &[],
    };
    for kind in path {
        office.apply(bare(kind.clone(), Subject::Device, laptop), &recovery);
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
            &recovery,
        );
    }
    laptop
}

#[test]
fn a_standing_and_a_refusal_s_standing_say_themselves_in_words() {
    let words: Vec<String> = [
        Standing::Admitted,
        Standing::Locked,
        Standing::Wiped,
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
            "wiped",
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
            &key()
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
        &office.dora.clone(),
    );
    assert_eq!(
        said(&refusal(
            &office.register,
            bare(Kind::Lock, Subject::Foreign, id),
            &office.carla
        )),
        "lock of a foreign device is signed by one holder of `lock`, `full` or the recovery key, \
         or its owner"
    );
    office
        .register
        .judge(
            &signed(bare(Kind::Lock, Subject::Foreign, id), &office.ben),
            common::CLOCK,
        )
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
            said(&refusal(&office.register, act, &office.dora)),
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
        said(&refusal(&office.register, again(), &office.dora)),
        format!(
            "the name laptop-1 is held by {laptop}, which is admitted: a name is freed by a \
             logged revoke alone"
        )
    );
    office.apply(
        bare(Kind::Lock, Subject::Device, laptop),
        &office.anna.clone(),
    );
    assert!(matches!(
        refusal(&office.register, again(), &office.dora),
        Refusal::Named {
            standing: Standing::Locked,
            ..
        }
    ));
    office.apply(
        bare(Kind::Revoke, Subject::Device, laptop),
        &office.anna.clone(),
    );
    // Revoked, it is still found by its name, so that a lift reaches it ...
    assert_eq!(
        office
            .register
            .named("laptop-1", &[Subject::Device])
            .map(|(id, _)| *id),
        Some(laptop)
    );
    office.apply(again(), &office.dora.clone());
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
            &office.anna
        )),
        format!(
            "the name laptop-1 is held by {id}, which is admitted: a name is freed by a logged \
             revoke alone"
        )
    );
    office.apply(
        bare(Kind::Revoke, Subject::Device, id),
        &office.anna.clone(),
    );
    office.apply(
        bare(Kind::Lift, Subject::Device, laptop),
        &office.anna.clone(),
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
    office.apply(grant_, &office.anna.clone());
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
                &office.dora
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
            &eve
        ),
        Refusal::Unsigned { .. }
    ));
    office.apply(
        replacing("gw", "berlin", Role::Infrastructure, None, None),
        &dora,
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
        office.apply(bare(kind, Subject::Device, owned), &office.carla.clone());
    }
    assert_eq!(
        office.register.subject(&owned).map(|held| held.standing),
        Some(Standing::Wiped)
    );
}

/// Verifies: REQ-IDENTITY-332, REQ-IDENTITY-333, Q-389, decision 0418 item 1,
/// D-20261229-2152-18. Technique: partition. Oracle: specification.
///
/// A renewal of the same person with the same rights is the renewed key's
/// own, or one holder of `full`'s -- the recovery key's only where no other
/// holder of `full` stands; anything beyond
/// -- another person, other rights -- is one holder of `full`'s alone, as a
/// grant is.
#[test]
fn a_renewal_is_its_key_s_own_and_anything_beyond_it_one_holder_of_full_s() {
    let mut office = Office::staffed();
    let carla = at_sites(Right::Lock, &["berlin"]);
    let (old, new) = (office.carla.clone(), key());
    let same = common::renewal(&office.register, (&old, &new), CARLA, carla.clone());
    let signers = office
        .register
        .judge(&signed(same.clone(), &old), common::CLOCK)
        .expect("its own key");
    assert!(signers.own);
    let signers = office
        .register
        .judge(&signed(same.clone(), &office.anna), common::CLOCK)
        .expect("one holder of `full`");
    assert!(!signers.own);
    assert!(matches!(
        refusal(&office.register, same.clone(), &office.recovery),
        Refusal::Living { .. }
    ));
    for (person, rights, what) in [
        (ANNA, carla.clone(), "another person"),
        (CARLA, on_project(Right::Lock), "other rights"),
    ] {
        let beyond = common::renewal(&office.register, (&old, &new), person, rights);
        for signer in [&old, &office.recovery] {
            assert_eq!(
                said(&refusal(&office.register, beyond.clone(), signer)),
                "renewal of an administrator's key is signed by one holder of `full` under their \
                 own signature; the recovery key enters an administrator only by a succession, \
                 in place of every holder of `full` (D-20261229-2152-18)",
                "{what}"
            );
        }
        let signers = office
            .register
            .judge(&signed(beyond, &office.anna), common::CLOCK)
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
            &office.anna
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
            &old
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
            &old
        )),
        format!(
            "{} is a key the register names already, as an administrator's or as the recovery \
             key, and one key is one signer",
            office.register.key_id(&public(&office.recovery))
        )
    );
    office.apply(same, &old);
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

/// Verifies: REQ-IDENTITY-332, REQ-IDENTITY-333, Q-389, decision 0418 items 1
/// and 5, D-20261229-2152-18. Technique: state transition. Oracle:
/// specification.
///
/// A suspended key is renewed to its person with its rights by one holder
/// of `full` -- the way back in -- never by itself, and by the recovery key
/// only where no other holder of `full` stands; a
/// removed key by one holder of `full` alone, as entering its person anew.
#[test]
fn a_key_suspended_or_removed_is_renewed_by_one_holder_of_full() {
    let mut office = Office::staffed();
    let dora = office.register.key_id(&public(&office.dora));
    office.apply(
        bare(Kind::Suspend, Subject::Administrator, dora),
        &office.anna.clone(),
    );
    let suspended = common::renewal(
        &office.register,
        (&office.dora, &key()),
        DORA,
        on_project(Right::Enrol),
    );
    assert!(matches!(
        refusal(&office.register, suspended.clone(), &office.dora),
        Refusal::Suspended { .. }
    ));
    assert!(
        office
            .register
            .judge(&signed(suspended.clone(), &office.anna), common::CLOCK)
            .is_ok()
    );
    assert!(matches!(
        refusal(&office.register, suspended.clone(), &office.recovery),
        Refusal::Living { .. }
    ));
    let old = office.carla.clone();
    let carla = office.register.key_id(&public(&old));
    office.apply(bare(Kind::Removal, Subject::Administrator, carla), &old);
    let after = common::renewal(
        &office.register,
        (&old, &key()),
        CARLA,
        at_sites(Right::Lock, &["berlin"]),
    );
    assert!(matches!(
        refusal(&office.register, after.clone(), &old),
        Refusal::Stranger { .. }
    ));
    assert!(matches!(
        refusal(&office.register, after.clone(), &office.recovery),
        Refusal::Unsigned { .. }
    ));
    assert!(
        office
            .register
            .judge(&signed(after, &office.anna), common::CLOCK)
            .is_ok()
    );
}

/// Verifies: REQ-IDENTITY-333, Q-384, decision 0418 item 5, the
/// coordinator's ruling on simpler-r43 E1 (2026-12-30). Technique:
/// partition of the signer, with a breaker. Oracle: specification.
///
/// Where the register names no recovery key, one holder of `full` names
/// it; in place of one, the recovery key before names its successor alone.
/// The breaker: one key holding `full` -- Ben's -- names none of its own,
/// so that it cannot take the way back (0418 item 5) from the others.
#[test]
fn the_recovery_key_is_named_anew_by_the_one_before_alone_and_never_as_another_key() {
    let mut register = Register::new(PROJECT);
    let (anna, first) = (key(), key());
    register
        .apply(
            &signed(grant(&register, &anna, ANNA, Grants::full()), &anna),
            common::CLOCK,
        )
        .expect("the founding grant");
    assert!(register.recovery().is_none());
    register
        .apply(
            &signed(common::recovery(&register, &first), &anna),
            common::CLOCK,
        )
        .expect("the first recovery key, named by one holder of `full`");
    assert_eq!(register.recovery(), Some(&public(&first)));
    let mut office = Office::staffed();
    assert_eq!(office.register.recovery(), Some(&public(&office.recovery)));
    let replacing = key();
    let named = || common::recovery(&office.register, &replacing);
    for signer in [&office.carla, &office.ben, &office.anna] {
        assert_eq!(
            said(&refusal(&office.register, named(), signer)),
            "recovery of an administrator's key is signed by the recovery key it replaces, \
             alone, so that no one key holding `full` names a recovery key of its own (decision \
             0418 item 5); a lost recovery key is replaced by a fenced act of the administrators, \
             which atomos does not have yet"
        );
    }
    // Never a key the register names already: the recovery key itself, or
    // an administrator's; and the recovery key is granted to nobody.
    assert!(matches!(
        refusal(
            &office.register,
            common::recovery(&office.register, &office.recovery),
            &office.recovery
        ),
        Refusal::Held { .. }
    ));
    assert!(matches!(
        refusal(
            &office.register,
            common::recovery(&office.register, &office.dora),
            &office.recovery
        ),
        Refusal::Standing { .. }
    ));
    assert!(matches!(
        refusal(
            &office.register,
            grant(&office.register, &office.recovery, CARLA, Grants::full()),
            &office.anna
        ),
        Refusal::Held { .. }
    ));
    // Only an administrator's key's subject takes it.
    let mut misplaced = named();
    misplaced.subject = Subject::Device;
    assert_eq!(
        said(&refusal(&office.register, misplaced, &office.recovery)),
        "a device takes no recovery"
    );
    // The one before names its successor alone, and signs nothing after.
    let recovery = office.recovery.clone();
    let successor = named();
    office.apply(successor, &recovery);
    assert_eq!(office.register.recovery(), Some(&public(&replacing)));
    let laptop = office.admit(Subject::Device, "laptop-9", None, Role::Endpoint, None);
    assert!(matches!(
        refusal(
            &office.register,
            bare(Kind::Lock, Subject::Device, laptop),
            &recovery
        ),
        Refusal::Stranger { .. }
    ));
}

/// What the register answers an act signed by one key: logged, or refused
/// for its signer, for a signer it does not know, for a suspended one, or
/// for the recovery key acting beside a living holder of `full`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    /// It holds.
    Passed,
    /// Its signer holds no right it asks.
    Unsigned,
    /// Its signer is no key the register knows for it.
    Stranger,
    /// Its signer is suspended.
    Suspended,
    /// The recovery key acts on the administrator list beside a holder of
    /// `full` that stands.
    Living,
}

/// The register's answer to `act` signed by `key`.
fn verdict(register: &Register, act: Act, key: &PrivateKey) -> Verdict {
    match register.judge(&signed(act, key), common::CLOCK) {
        Ok(_) => Verdict::Passed,
        Err(Refusal::Unsigned { .. }) => Verdict::Unsigned,
        Err(Refusal::Stranger { .. }) => Verdict::Stranger,
        Err(Refusal::Suspended { .. }) => Verdict::Suspended,
        Err(Refusal::Living { .. }) => Verdict::Living,
        Err(other) => panic!("another refusal: {}", said(&other)),
    }
}

/// The office of the decision table: [`Office::staffed`] with `extra`
/// persons more holding `full`, a laptop and a router at berlin owned by
/// `owner`, a plane instance, and Anna's second key suspended.
struct Table {
    office: Office,
    owner: PrivateKey,
    laptop: Id,
    router: Id,
    plane: Id,
}

impl Table {
    fn new(extra: u8) -> Self {
        let mut office = Office::staffed();
        let anna = office.anna.clone();
        for number in 0..extra {
            let act = grant(
                &office.register,
                &key(),
                common::person(100 + number),
                Grants::full(),
            );
            office.apply(act, &anna);
        }
        let owner = key();
        let laptop = office.admit(
            Subject::Device,
            "laptop-1",
            Some("berlin"),
            Role::Endpoint,
            Some(&owner),
        );
        let router = office.admit(
            Subject::Device,
            "gw",
            Some("berlin"),
            Role::Infrastructure,
            Some(&owner),
        );
        let plane = office.admit_by_full(Subject::Plane, "plane-1");
        let second = office.register.key_id(&public(&office.anna_second));
        office.apply(bare(Kind::Suspend, Subject::Administrator, second), &anna);
        Self {
            office,
            owner,
            laptop,
            router,
            plane,
        }
    }

    /// `kinds`, each about `about`, a `subject`, applied by Anna.
    fn moved(&mut self, kinds: &[Kind], subject: Subject, about: Id) {
        let anna = self.office.anna.clone();
        for kind in kinds {
            self.office.apply(bare(kind.clone(), subject, about), &anna);
        }
    }

    /// The key id of `key`.
    fn id(&self, key: &PrivateKey) -> Id {
        self.office.register.key_id(&public(key))
    }
}

/// A row of the decision table: what it is, the act made on a table, and
/// the verdict for each signer, in the order of [`columns`].
type Row = (&'static str, fn(&mut Table) -> Act, [Verdict; 6]);

/// The signers of the decision table's columns: Carla (`lock` at berlin),
/// Dora (`enrol` on the project), Ben (`full`), Anna's suspended second key
/// (`full`), the recovery key, and the machines' owner.
fn columns(table: &Table) -> [PrivateKey; 6] {
    [
        table.office.carla.clone(),
        table.office.dora.clone(),
        table.office.ben.clone(),
        table.office.anna_second.clone(),
        table.office.recovery.clone(),
        table.owner.clone(),
    ]
}

/// The decision table of decision 0379 item 3 as decision 0418 amends it,
/// over every act and the signers of [`columns`].
fn rows() -> Vec<Row> {
    [
        machine_rows(),
        subject_rows(),
        granting_rows(),
        renewing_rows(),
    ]
    .concat()
}

/// The rows of the decision table over acts on a machine: its lock,
/// unlock, revocation, lift and wipe, an endpoint's and an infrastructure
/// machine's.
fn machine_rows() -> Vec<Row> {
    use Verdict::{Passed as P, Suspended as X, Unsigned as U};
    vec![
        (
            "lock an endpoint",
            |t| bare(Kind::Lock, Subject::Device, t.laptop),
            [P, U, P, X, P, P],
        ),
        (
            "lock an infrastructure machine",
            |t| bare(Kind::Lock, Subject::Device, t.router),
            [U, U, P, X, P, U],
        ),
        (
            "unlock an endpoint",
            |t| {
                t.moved(&[Kind::Lock], Subject::Device, t.laptop);
                bare(Kind::Unlock, Subject::Device, t.laptop)
            },
            [U, U, P, X, P, U],
        ),
        (
            "unlock an infrastructure machine",
            |t| {
                t.moved(&[Kind::Lock], Subject::Device, t.router);
                bare(Kind::Unlock, Subject::Device, t.router)
            },
            [U, U, P, X, P, U],
        ),
        (
            "revoke an endpoint",
            |t| bare(Kind::Revoke, Subject::Device, t.laptop),
            [U, U, P, X, P, U],
        ),
        (
            "revoke an infrastructure machine",
            |t| bare(Kind::Revoke, Subject::Device, t.router),
            [U, U, P, X, P, U],
        ),
        (
            "lift an endpoint",
            |t| {
                t.moved(&[Kind::Revoke], Subject::Device, t.laptop);
                bare(Kind::Lift, Subject::Device, t.laptop)
            },
            [U, U, P, X, P, U],
        ),
        (
            "lift an infrastructure machine",
            |t| {
                t.moved(&[Kind::Revoke], Subject::Device, t.router);
                bare(Kind::Lift, Subject::Device, t.router)
            },
            [U, U, P, X, P, U],
        ),
        (
            "wipe an endpoint",
            |t| {
                t.moved(&[Kind::Lock], Subject::Device, t.laptop);
                bare(Kind::Wipe, Subject::Device, t.laptop)
            },
            [U, U, P, X, P, P],
        ),
        (
            "wipe an infrastructure machine",
            |t| {
                t.moved(&[Kind::Lock], Subject::Device, t.router);
                bare(Kind::Wipe, Subject::Device, t.router)
            },
            [U, U, P, X, P, U],
        ),
    ]
}

/// The rows of the decision table over admitting a machine, a plane
/// instance's acts, and a kind this reader does not know.
fn subject_rows() -> Vec<Row> {
    use Verdict::{Passed as P, Stranger as S, Suspended as X, Unsigned as U};
    vec![
        (
            "admit a device",
            |_| {
                let (id, admitted) = admission(
                    Subject::Device,
                    "laptop-2",
                    Some("berlin"),
                    Role::Endpoint,
                    None,
                );
                act(Kind::Admit, Subject::Device, id, Body::Admission(admitted))
            },
            [U, P, P, X, P, S],
        ),
        (
            "supersede a device",
            |t| {
                let (_, mut admitted) = admission(
                    Subject::Device,
                    "laptop-1",
                    Some("berlin"),
                    Role::Endpoint,
                    Some(&t.owner),
                );
                admitted.identity = b"reinstalled".to_vec();
                act(
                    Kind::Supersede,
                    Subject::Device,
                    Id::of(PROJECT, Subject::Device, &admitted.identity),
                    Body::Supersession {
                        supersedes: t.laptop,
                        admission: admitted,
                    },
                )
            },
            [U, P, P, X, P, S],
        ),
        (
            "admit a plane instance",
            |_| {
                let (id, admitted) =
                    admission(Subject::Plane, "plane-2", None, Role::Infrastructure, None);
                act(Kind::Admit, Subject::Plane, id, Body::Admission(admitted))
            },
            [U, U, P, X, P, S],
        ),
        (
            "suspend a plane instance",
            |t| bare(Kind::Suspend, Subject::Plane, t.plane),
            [U, U, P, X, P, S],
        ),
        (
            "release a plane instance",
            |t| {
                t.moved(&[Kind::Suspend], Subject::Plane, t.plane);
                bare(Kind::Release, Subject::Plane, t.plane)
            },
            [U, U, P, X, P, S],
        ),
        (
            "revoke a plane instance",
            |t| bare(Kind::Revoke, Subject::Plane, t.plane),
            [U, U, P, X, P, S],
        ),
        (
            "a kind this reader does not know",
            |t| {
                act(
                    Kind::Unknown("quarantine".to_owned()),
                    Subject::Device,
                    t.laptop,
                    Body::Fields(vec![("until".to_owned(), "the audit".to_owned())]),
                )
            },
            [U, U, P, X, P, S],
        ),
    ]
}

/// The rows of the decision table over the administrator list: a grant,
/// a scope, a removal, a suspension and a release.
fn granting_rows() -> Vec<Row> {
    use Verdict::{Living as L, Passed as P, Stranger as S, Suspended as X, Unsigned as U};
    vec![
        (
            "grant another person a key",
            |t| {
                grant(
                    &t.office.register,
                    &key(),
                    common::person(9),
                    on_project(Right::Lock),
                )
            },
            [U, U, P, X, U, S],
        ),
        (
            "scope a key anew",
            |t| {
                act(
                    Kind::Scope,
                    Subject::Administrator,
                    t.id(&t.office.carla),
                    Body::Scope(on_project(Right::Lock).into()),
                )
            },
            [U, U, P, X, U, S],
        ),
        (
            "remove a key",
            |t| bare(Kind::Removal, Subject::Administrator, t.id(&t.office.carla)),
            [P, U, P, X, L, S],
        ),
        (
            "suspend a key",
            |t| bare(Kind::Suspend, Subject::Administrator, t.id(&t.office.carla)),
            [U, U, P, X, L, S],
        ),
        (
            "release a key",
            |t| {
                let dora = t.id(&t.office.dora);
                t.moved(&[Kind::Suspend], Subject::Administrator, dora);
                bare(Kind::Release, Subject::Administrator, dora)
            },
            [U, X, P, X, P, S],
        ),
    ]
}

/// The rows of the decision table over a key's renewal, the recovery
/// key's naming, and the succession.
fn renewing_rows() -> Vec<Row> {
    use Verdict::{Living as L, Passed as P, Stranger as S, Suspended as X, Unsigned as U};
    vec![
        (
            "renew a key to its person and rights",
            |t| {
                common::renewal(
                    &t.office.register,
                    (&t.office.carla, &key()),
                    CARLA,
                    at_sites(Right::Lock, &["berlin"]),
                )
            },
            [P, U, P, X, L, S],
        ),
        (
            "renew a suspended key to its person and rights",
            |t| {
                let carla = t.id(&t.office.carla);
                t.moved(&[Kind::Suspend], Subject::Administrator, carla);
                common::renewal(
                    &t.office.register,
                    (&t.office.carla, &key()),
                    CARLA,
                    at_sites(Right::Lock, &["berlin"]),
                )
            },
            [X, U, P, X, L, S],
        ),
        (
            "renew a key beyond its rights",
            |t| {
                common::renewal(
                    &t.office.register,
                    (&t.office.carla, &key()),
                    CARLA,
                    on_project(Right::Lock),
                )
            },
            [U, U, P, X, U, S],
        ),
        (
            "name the recovery key anew",
            |t| common::recovery(&t.office.register, &key()),
            [U, U, U, X, P, S],
        ),
        (
            "enter an administrator by succession",
            |t| {
                succession(
                    &t.office.register,
                    &key(),
                    common::person(9),
                    Grants::full(),
                    t.office.register.full_holders(),
                )
            },
            [U, U, U, X, P, S],
        ),
    ]
}

/// Verifies: REQ-IDENTITY-332, REQ-IDENTITY-333, decision 0379 item 3 as
/// decision 0418 amends it, Q-486 as amended, D-20261229-2152-18. Technique:
/// decision table over every act and signer -- a holder of the act's right
/// where it is placed (Carla's `lock`, Dora's `enrol`), a holder of `full`, a
/// holder of neither, a suspended key, the recovery key, the machines' owner.
/// Oracle: specification, the module's table written out.
///
/// The breakers are the table's cells themselves: an arm put back as it
/// stood -- holders of `lock` unlocking an endpoint, the recovery key
/// granting, an owner wiping an infrastructure machine -- turns its cell
/// red.
#[test]
fn every_act_is_judged_by_its_one_signer_as_the_decision_table_says() {
    for (what, made, verdicts) in rows() {
        let mut table = Table::new(0);
        let act = made(&mut table);
        for (signer, wanted) in columns(&table).iter().zip(verdicts) {
            assert_eq!(
                verdict(&table.office.register, act.clone(), signer),
                wanted,
                "{what}, signed by {}",
                public(signer).fingerprint()
            );
        }
    }
}

/// Verifies: REQ-IDENTITY-331, decision 0418 item 2. Technique: decision
/// table, its column of two signatures. Oracle: specification.
///
/// Every act of the decision table, carrying a second signature beside its
/// actor's, is refused where it is read -- whoever the two are.
#[test]
fn every_act_with_two_signatures_is_refused_where_it_is_read() {
    for (what, made, _) in rows() {
        let mut table = Table::new(0);
        let act = made(&mut table);
        let text = cosigned_text(&act, &[&table.office.ben, &table.office.anna]);
        assert!(
            matches!(
                act::read(text.as_bytes()),
                Err(act::Error::Signed { count: 2 })
            ),
            "{what}"
        );
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-IDENTITY-332, decision 0418 item 1 ("there is no mode
    /// with several administrators"). Technique: property, metamorphic over
    /// the number of persons holding `full`. Oracle: the decision table at
    /// one count.
    ///
    /// No verdict of the table depends on how many administrators the
    /// project has: with any number of persons holding `full` more, every
    /// cell says what it says with none. (The one count that refuses -- a
    /// second person's grant in a project without a plane -- is the
    /// command line's and `validate`'s, D-20261229-2152-16, which the
    /// planelessone block builds; never the register's.)
    #[test]
    fn no_verdict_depends_on_how_many_administrators_the_project_has(extra in 1u8..4) {
        for (what, made, verdicts) in rows() {
            let mut table = Table::new(extra);
            let act = made(&mut table);
            for (signer, wanted) in columns(&table).iter().zip(verdicts) {
                prop_assert_eq!(
                    verdict(&table.office.register, act.clone(), signer),
                    wanted,
                    "{} with {} persons more",
                    what,
                    extra
                );
            }
        }
    }
}

/// Verifies: REQ-IDENTITY-333, D-20261229-2152-17, D-20261229-2152-18, the
/// coordinator's ruling on C1 (2026-12-29). Technique: state transition.
/// Oracle: specification.
///
/// A project whose one administrator is gone gets a new one by the
/// recovery key: one act enters the successor with `full` and suspends
/// every key of the one before, whose keys are refused from that act on;
/// the successor acts at once, and removes the one gone only once the
/// succession's probation has ended (the next test).
#[test]
fn a_project_whose_administrator_is_gone_gets_a_successor_by_the_recovery_key() {
    let mut office = Office::founded();
    let second = grant(&office.register, &office.anna_second, ANNA, Grants::full());
    office.apply(second, &office.anna.clone());
    let successor = key();
    let entered = succession(
        &office.register,
        &successor,
        BEN,
        Grants::full(),
        office.register.full_holders(),
    );
    assert_eq!(
        office.register.full_holders().len(),
        2,
        "both of Anna's keys hold `full`"
    );
    let signers = office
        .register
        .judge(&signed(entered.clone(), &office.recovery), common::CLOCK)
        .expect("the recovery key enters the successor");
    assert_eq!(signers.actor, Actor::Recovery);
    assert!(signers.full);
    office.apply(entered, &office.recovery.clone());
    for anna in [&office.anna, &office.anna_second] {
        assert_eq!(
            office
                .register
                .administrator(&public(anna))
                .map(|held| held.standing),
            Some(Standing::Suspended)
        );
        assert!(matches!(
            refusal(
                &office.register,
                grant(&office.register, &key(), CARLA, Grants::full()),
                anna
            ),
            Refusal::Suspended { .. }
        ));
    }
    assert_eq!(
        office.register.full_holders(),
        [office.register.key_id(&public(&successor))].into(),
        "the successor alone holds `full`, admitted"
    );
    let granted = grant(
        &office.register,
        &key(),
        CARLA,
        at_sites(Right::Lock, &["berlin"]),
    );
    let signers = office
        .register
        .judge(&signed(granted, &successor), common::CLOCK)
        .expect("the successor acts at once");
    assert!(signers.full);
}

/// Verifies: REQ-IDENTITY-334, D-20261231-0245. Technique: boundary value
/// of the logged time, with breakers. Oracle: specification.
///
/// For 30 days from a succession's logged time the administrator it
/// entered -- and anyone they enter, and the recovery key -- cannot remove,
/// change the rights of or renew away a key that held `full` before it,
/// and no recovery key is named anew; they can release such a key, and so
/// can the recovery key: whoever holds the paper keeps the way back, and a
/// thief of it cannot make the takeover final. Refused at day 29, taken at
/// day 30. The breakers: each act the probation forbids, signed by the
/// successor, by a key the successor granted, and by the recovery key.
#[test]
fn a_succession_s_successor_is_on_probation_for_thirty_days_from_its_logged_time() {
    let mut office = Office::founded();
    let second = grant(&office.register, &office.anna_second, ANNA, Grants::full());
    office.apply(second, &office.anna.clone());
    let (anna, second) = (
        office.register.key_id(&public(&office.anna)),
        office.register.key_id(&public(&office.anna_second)),
    );
    let successor = key();
    let entered = succession(
        &office.register,
        &successor,
        BEN,
        Grants::full(),
        office.register.full_holders(),
    );
    office.apply(entered, &office.recovery.clone());
    let until = common::CLOCK + atomos_register::standing::PROBATION;
    assert_eq!(atomos_register::standing::PROBATION, 30 * common::DAY);
    assert_eq!(office.register.probation_of(&anna), Some(until));
    assert_eq!(office.register.probation_of(&second), Some(until));
    assert_eq!(
        office
            .register
            .probation_of(&office.register.key_id(&public(&successor))),
        None
    );
    // A key the successor enters is held by the probation as they are.
    let helper = key();
    let granted = grant(&office.register, &helper, CARLA, Grants::full());
    office.apply(granted, &successor);
    held_on_probation(&office, (&successor, &helper), (anna, second), until);
    let refused = office
        .register
        .judge(
            &signed(
                bare(Kind::Removal, Subject::Administrator, anna),
                &successor,
            ),
            until - common::DAY,
        )
        .expect_err("day 29");
    assert_eq!(
        said(&refused),
        format!(
            "{anna} held `full` before a succession that is on probation until 2027-01-24: until \
             then nobody but a key it carried forward removes it, changes its rights or renews it \
             away (D-20261231-0245), so that whoever holds the recovery key can still release it"
        )
    );
    // A key it carried forward acts on another such key as it would.
    office.apply(
        bare(Kind::Release, Subject::Administrator, second),
        &office.recovery.clone(),
    );
    office
        .register
        .judge(
            &signed(
                bare(Kind::Removal, Subject::Administrator, anna),
                &office.anna_second,
            ),
            common::CLOCK,
        )
        .expect("a key carried forward is held by no probation");
    // Day 30: everything it forbade is taken.
    for (what, made) in forbidden(&office.register, &office.anna, (anna, second)) {
        office
            .register
            .judge(&signed(made, &successor), until)
            .unwrap_or_else(|refusal| panic!("{what} on day 30: {}", said(&refusal)));
    }
    let named = common::recovery(&office.register, &key());
    office
        .register
        .judge(&signed(named, &office.recovery), until)
        .expect("a recovery key named anew on day 30");
    office.now = until;
    office.apply(
        bare(Kind::Removal, Subject::Administrator, anna),
        &successor,
    );
    assert_eq!(
        office
            .register
            .administrator(&public(&office.anna))
            .map(|held| held.standing),
        Some(Standing::Removed)
    );
}

/// The acts a succession's probation forbids against Anna's keys in
/// `register`, `anna` and `second` -- `anna_key` her first: her first key
/// removed, her second's rights changed, and her first renewed away.
fn forbidden(
    register: &Register,
    anna_key: &PrivateKey,
    (anna, second): (Id, Id),
) -> [(&'static str, Act); 3] {
    [
        (
            "remove a key carried forward",
            bare(Kind::Removal, Subject::Administrator, anna),
        ),
        (
            "change its rights",
            act(
                Kind::Scope,
                Subject::Administrator,
                second,
                Body::Scope(on_project(Right::Lock).into()),
            ),
        ),
        (
            "renew it away",
            common::renewal(register, (anna_key, &key()), ANNA, Grants::full()),
        ),
    ]
}

/// In `office`, whose succession entered `successor` -- who granted
/// `helper` -- and is on probation until `until`: at its first moment, on
/// day 29 and at its last millisecond, each act [`forbidden`] against Anna's
/// keys `anna` and `second` is refused to both, a recovery key named anew
/// is refused, and a release -- by the successor or by whoever holds the
/// paper -- is taken.
fn held_on_probation(
    office: &Office,
    (successor, helper): (&PrivateKey, &PrivateKey),
    (anna, second): (Id, Id),
    until: u64,
) {
    for (at, day) in [
        (common::CLOCK, 0),
        (until - common::DAY, 29),
        (until - 1, 29),
    ] {
        for signer in [successor, helper] {
            for (what, made) in forbidden(&office.register, &office.anna, (anna, second)) {
                let refused = office
                    .register
                    .judge(&signed(made, signer), at)
                    .expect_err(what);
                assert!(
                    matches!(refused, Refusal::Probation { .. }),
                    "{what} on day {day}: {}",
                    said(&refused)
                );
            }
        }
        let named = common::recovery(&office.register, &key());
        let refused = office
            .register
            .judge(&signed(named, &office.recovery), at)
            .expect_err("a recovery key named anew");
        assert_eq!(
            said(&refused),
            "a succession is on probation until 2027-01-24, and no recovery key is named anew \
             before it (D-20261231-0245): the recovery key stays the way back to the keys it \
             suspended"
        );
        // Released, by the successor or by whoever holds the paper.
        for signer in [successor, &office.recovery] {
            office
                .register
                .judge(
                    &signed(bare(Kind::Release, Subject::Administrator, anna), signer),
                    at,
                )
                .expect("a key carried forward is released on probation");
        }
    }
}

/// Verifies: REQ-IDENTITY-333, decision 0418 item 1, D-20261231-0245.
/// Technique: error guessing -- the same act offered twice, two acts signed
/// against one standing. Oracle: specification.
///
/// A succession offered again is refused as repeated, and a second one
/// signed against the same standing is refused once the first is logged:
/// it names keys that no longer stand admitted with `full`, and leaves the
/// first's successor beside the one it would enter.
#[test]
fn a_succession_offered_again_or_signed_against_the_same_standing_is_refused() {
    let mut office = Office::staffed();
    let held = office.register.full_holders();
    let first = succession(
        &office.register,
        &key(),
        common::person(7),
        Grants::full(),
        held.clone(),
    );
    let second = succession(
        &office.register,
        &key(),
        common::person(8),
        Grants::full(),
        held,
    );
    office.apply(first.clone(), &office.recovery.clone());
    assert_eq!(
        refusal(&office.register, first.clone(), &office.recovery),
        Refusal::Repeated { id: first.id }
    );
    assert!(matches!(
        refusal(&office.register, second, &office.recovery),
        Refusal::Unheld { .. } | Refusal::Beside { .. }
    ));
}

/// Verifies: REQ-IDENTITY-333, D-20261229-2152-18 as the coordinator's ruling
/// on C1 and C2 makes it judgeable (acts-r7, item 2). Technique: partition of
/// what a succession names. Oracle: specification.
///
/// A succession names every admitted key holding `full` and nothing else:
/// one left out -- with a plane, a holder of `full` who can still sign --
/// is refused, its sentence saying that a holder of `full` enters an
/// administrator by a grant under their own signature; a key named that
/// holds no `full`, or is suspended already, is refused; the successor holds
/// `full`; and only the recovery key signs it. The breaker: without the
/// check of what it names, the recovery key would enter a second
/// administrator beside Ben, who can still sign.
#[test]
fn a_succession_names_every_holder_of_full_and_nothing_else_and_is_the_recovery_key_s_alone() {
    let mut office = Office::staffed();
    office.admit_by_full(Subject::Plane, "plane-1");
    let anna = office.register.key_id(&public(&office.anna));
    let second = office.register.key_id(&public(&office.anna_second));
    let ben = office.register.key_id(&public(&office.ben));
    let carla = office.register.key_id(&public(&office.carla));
    let successor = key();
    let entering = |register: &Register, suspends: BTreeSet<Id>, rights: Grants| {
        succession(register, &successor, common::person(7), rights, suspends)
    };
    let beside = entering(&office.register, [anna, second].into(), Grants::full());
    assert_eq!(
        said(&refusal(&office.register, beside, &office.recovery)),
        format!(
            "{ben} holds `full` and stays admitted beside the administrator the act enters: the \
             recovery key enters one only in place of every holder of `full`, suspending each \
             (D-20261229-2152-18), and a holder of `full` enters one by a grant under their own \
             signature"
        )
    );
    let more = entering(
        &office.register,
        [anna, second, ben, carla].into(),
        Grants::full(),
    );
    assert_eq!(
        said(&refusal(&office.register, more, &office.recovery)),
        format!(
            "{carla} is no admitted key holding `full`, and a succession suspends those keys alone"
        )
    );
    let lesser = entering(
        &office.register,
        office.register.full_holders(),
        on_project(Right::Lock),
    );
    assert_eq!(
        said(&refusal(&office.register, lesser, &office.recovery)),
        "an administrator the recovery key enters stands in for every holder of `full`, and is \
         granted `full` and nothing less"
    );
    let whole = entering(
        &office.register,
        office.register.full_holders(),
        Grants::full(),
    );
    for signer in [&office.ben, &office.anna] {
        assert_eq!(
            said(&refusal(&office.register, whole.clone(), signer)),
            "succession of an administrator's key is signed by the recovery key alone, in place of \
             every holder of `full` (D-20261229-2152-18): a holder of `full` enters an \
             administrator by a grant under their own signature"
        );
    }
    // A key suspended already is not named again: it signs nothing anyway.
    office.apply(
        bare(Kind::Suspend, Subject::Administrator, second),
        &office.anna.clone(),
    );
    let again = entering(&office.register, [anna, second, ben].into(), Grants::full());
    assert!(matches!(
        refusal(&office.register, again, &office.recovery),
        Refusal::Unheld { about } if about == second
    ));
    let named = entering(&office.register, [anna, ben].into(), Grants::full());
    office.apply(named, &office.recovery.clone());
    assert_eq!(
        office.register.full_holders(),
        [office.register.key_id(&public(&successor))].into()
    );
    // Carla, who holds no `full`, stays as she was.
    assert_eq!(
        office
            .register
            .administrator(&public(&office.carla))
            .map(|held| held.standing),
        Some(Standing::Admitted)
    );
}

/// Verifies: REQ-IDENTITY-333, D-20261231-0245, D-20261229-2152-18,
/// decision 0418 item 5. Technique: decision table, with breakers. Oracle:
/// specification.
///
/// The recovery key enters, replaces or stops a key that holds `full` by
/// a succession alone: its renewal, suspension and removal of one are
/// refused whether or not another holder of `full` stands -- the breakers
/// are the ways it would take a living administrator's place without a
/// succession, which keeps no record and suspends nobody -- and of a key
/// that holds less while a holder of `full` stands. A release is its own
/// whatever stands (the next test). The one administrator who lost their
/// key comes back by a succession: the same person with a new key, the
/// old key suspended by the act.
#[test]
fn the_recovery_key_enters_replaces_or_stops_a_holder_of_full_by_a_succession_alone() {
    let paper_said = |about: Id| {
        format!(
            "{about} holds `full`, and the recovery key enters, replaces or stops a holder of \
             `full` by a succession alone, which suspends it in the same act (D-20261231-0245): \
             an administrator who lost their key comes back by a succession too, entering the \
             same person with a new key"
        )
    };
    for office in [Office::staffed(), Office::founded()] {
        let anna = office.register.key_id(&public(&office.anna));
        let breakers = [
            (
                "renew a holder of `full`'s key",
                common::renewal(
                    &office.register,
                    (&office.anna, &key()),
                    ANNA,
                    Grants::full(),
                ),
            ),
            (
                "suspend a holder of `full`",
                bare(Kind::Suspend, Subject::Administrator, anna),
            ),
            (
                "remove a holder of `full`",
                bare(Kind::Removal, Subject::Administrator, anna),
            ),
        ];
        for (what, made) in breakers {
            let refused = refusal(&office.register, made, &office.recovery);
            assert_eq!(said(&refused), paper_said(anna), "{what}");
        }
    }
    // A suspended holder of `full` is renewed by the recovery key no more.
    let mut office = Office::staffed();
    let ben = office.register.key_id(&public(&office.ben));
    office.apply(
        bare(Kind::Suspend, Subject::Administrator, ben),
        &office.anna.clone(),
    );
    let renewal = common::renewal(&office.register, (&office.ben, &key()), BEN, Grants::full());
    assert_eq!(
        said(&refusal(&office.register, renewal, &office.recovery)),
        paper_said(ben)
    );
    // A key that holds less, while a holder of `full` stands: theirs.
    let dora = office.register.key_id(&public(&office.dora));
    let living = office.register.full_holders();
    match refusal(
        &office.register,
        bare(Kind::Removal, Subject::Administrator, dora),
        &office.recovery,
    ) {
        Refusal::Living { holder } => {
            assert!(living.contains(&holder), "{holder} holds `full`");
            assert_eq!(
                said(&Refusal::Living { holder }),
                format!(
                    "{holder} holds `full` and stands admitted: the recovery key acts on the \
                     administrator list only where no other holder of `full` can sign \
                     (D-20261229-2152-18, decision 0418 item 5), and a holder of `full` does it \
                     under their own signature"
                )
            );
        }
        other => panic!("{}", said(&other)),
    }
    // The one administrator who lost their key comes back by a succession:
    // the same person with a new key, the old key suspended by the act.
    let mut office = Office::founded();
    let anna = office.register.key_id(&public(&office.anna));
    let renewed = key();
    let back = succession(
        &office.register,
        &renewed,
        ANNA,
        Grants::full(),
        [anna].into(),
    );
    office.apply(back, &office.recovery.clone());
    let anna_now = office.register.key_id(&public(&renewed));
    assert_eq!(office.register.full_holders(), [anna_now].into());
    assert_eq!(
        office
            .register
            .administrator(&public(&office.anna))
            .map(|held| held.standing),
        Some(Standing::Suspended)
    );
    assert_eq!(office.register.persons(), 1);
}

/// Verifies: REQ-IDENTITY-333, D-20261229-2152-18. Technique: partition.
/// Oracle: specification.
///
/// Where no key holding `full` stands admitted -- each suspended -- the
/// recovery key removes, suspends or renews a key that holds less: nobody
/// else can sign it.
#[test]
fn the_recovery_key_acts_on_a_key_holding_less_where_no_holder_of_full_stands() {
    let mut office = Office::staffed();
    let anna = office.anna.clone();
    for holder in [office.ben.clone(), office.anna_second.clone(), anna.clone()] {
        let id = office.register.key_id(&public(&holder));
        office.apply(bare(Kind::Suspend, Subject::Administrator, id), &anna);
    }
    assert_eq!(office.register.full_holders(), BTreeSet::new());
    let dora = office.register.key_id(&public(&office.dora));
    for made in [
        bare(Kind::Suspend, Subject::Administrator, dora),
        bare(Kind::Removal, Subject::Administrator, dora),
        common::renewal(
            &office.register,
            (&office.dora, &key()),
            DORA,
            on_project(Right::Enrol),
        ),
    ] {
        office
            .register
            .judge(&signed(made, &office.recovery), common::CLOCK)
            .expect("the recovery key, with no holder of `full` standing");
    }
}

/// Verifies: REQ-IDENTITY-333, decision 0418 item 5, the coordinator's
/// ruling on simpler-r43 E1 (2026-12-30). Technique: state transition,
/// with breakers. Oracle: specification.
///
/// One key holding `full` -- Ben's, stolen -- suspends every other holder
/// of `full` alone; it names no recovery key of its own; and the recovery
/// key before releases each of them while Ben's key still stands: the way
/// back in. Who acts last wins that race until the fenced act of
/// 10-absencefence ends it.
#[test]
fn one_key_holding_full_that_suspends_the_others_cannot_keep_them_from_the_recovery_key() {
    let mut office = Office::staffed();
    let ben = office.ben.clone();
    let others = [office.anna.clone(), office.anna_second.clone()];
    for other in &others {
        let id = office.register.key_id(&public(other));
        office.apply(bare(Kind::Suspend, Subject::Administrator, id), &ben);
    }
    assert_eq!(
        office.register.full_holders(),
        [office.register.key_id(&public(&ben))].into()
    );
    assert!(matches!(
        refusal(
            &office.register,
            common::recovery(&office.register, &key()),
            &ben
        ),
        Refusal::Unsigned { .. }
    ));
    let recovery = office.recovery.clone();
    for other in &others {
        let id = office.register.key_id(&public(other));
        office.apply(bare(Kind::Release, Subject::Administrator, id), &recovery);
        assert_eq!(
            office
                .register
                .administrator(&public(other))
                .map(|held| held.standing),
            Some(Standing::Admitted)
        );
    }
}
