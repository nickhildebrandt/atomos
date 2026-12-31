// SPDX-License-Identifier: Apache-2.0

//! A proposed act -- an act and the keys that would sign it, no signature
//! made -- judged by the one rule of who signs, as its signed act would be:
//! what a rehearsal of the command line judges without asking for a
//! passphrase (CLI-060). The relation held is that the two judgements are
//! one.

mod common;

use atomos_register::act::{Act, Body, Kind, Person, Proposed, Role};
use atomos_register::identity::Subject;
use atomos_register::standing::{Actor, Refusal, Register};
use atomos_vault::administrator::rights::Grants;
use atomos_vault::administrator::{PrivateKey, Schemed, Signature};
use proptest::prelude::*;

use common::{ANNA, Office, PROJECT, act, admission, bare, grant, key, public, recovery, signed};

/// The kinds an act on a machine is of, without a body.
const KINDS: [Kind; 6] = [
    Kind::Lock,
    Kind::Unlock,
    Kind::Revoke,
    Kind::Lift,
    Kind::Wipe,
    Kind::Suspend,
];

/// How many acts [`chosen`] chooses from: each bare kind, an admission, a
/// grant to a new person and a recovery key named.
const ACTS: usize = KINDS.len() + 3;

/// The proposal of `act` by `keys`: their public halves, in their order.
fn proposed(act: Act, keys: &[&PrivateKey]) -> Proposed {
    Proposed {
        act,
        signers: keys.iter().map(|key| public(key)).collect(),
    }
}

/// The act `which` of [`ACTS`] in `register`: a bare kind on `machine`, an
/// admission of a device at berlin, a grant of `newcomer` to a new person,
/// or `newcomer` named the recovery key.
fn chosen(
    register: &Register,
    which: usize,
    machine: atomos_register::identity::Id,
    newcomer: &PrivateKey,
) -> Act {
    match which.checked_sub(KINDS.len()) {
        None => bare(KINDS[which].clone(), Subject::Device, machine),
        Some(0) => {
            let (id, admitted) = admission(
                Subject::Device,
                "laptop-9",
                Some("berlin"),
                Role::Endpoint,
                None,
            );
            act(Kind::Admit, Subject::Device, id, Body::Admission(admitted))
        }
        Some(1) => grant(register, newcomer, Person([9; 16]), Grants::full()),
        Some(_) => recovery(register, newcomer),
    }
}

/// Whether `register` judges and applies `act` proposed by `keys` as it
/// does `act` signed by them: the same verdict, and the same register
/// after.
fn judged_alike(register: &Register, act: &Act, keys: &[&PrivateKey]) -> Result<(), TestCaseError> {
    prop_assert_eq!(
        register.judge(&proposed(act.clone(), keys)),
        register.judge(&signed(act.clone(), keys))
    );
    let mut by_signature = register.clone();
    let mut by_proposal = register.clone();
    prop_assert_eq!(
        by_proposal.apply(&proposed(act.clone(), keys)),
        by_signature.apply(&signed(act.clone(), keys))
    );
    prop_assert_eq!(by_proposal, by_signature);
    Ok(())
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: CLI-060. Technique: property, metamorphic. Oracle: relation.
    ///
    /// Every bare kind on an endpoint and on an infrastructure machine,
    /// admitted or locked, an admission, a grant and a recovery key named,
    /// proposed and signed by one to three of the office's keys, the
    /// recovery key, a newcomer's and a stranger's, repeats included: the
    /// proposal is judged as the signed act is.
    #[test]
    fn a_proposed_act_is_judged_as_its_signed_act_is(
        which in 0..ACTS,
        infrastructure in any::<bool>(),
        locked in any::<bool>(),
        signers in proptest::collection::vec(0..8_usize, 1..4),
    ) {
        let mut office = Office::staffed();
        let machine = if infrastructure {
            office.admit_by_full(Subject::Device, "gw")
        } else {
            office.admit(Subject::Device, "laptop-1", Some("berlin"), Role::Endpoint, None)
        };
        if locked {
            let recovery = office.recovery.clone();
            office.apply(bare(Kind::Lock, Subject::Device, machine), &[&recovery]);
        }
        let (newcomer, stranger) = (key(), key());
        let keys = [
            &office.anna,
            &office.anna_second,
            &office.ben,
            &office.carla,
            &office.dora,
            &office.recovery,
            &newcomer,
            &stranger,
        ];
        let chosen_keys: Vec<&PrivateKey> = signers.iter().map(|index| keys[*index]).collect();
        let act = chosen(&office.register, which, machine, &newcomer);
        judged_alike(&office.register, &act, &chosen_keys)?;
    }

    /// Verifies: CLI-060. Technique: property, metamorphic. Oracle: relation.
    ///
    /// A register with no administrator yet: its founding grant of a key,
    /// proposed and signed by that key, by another, or by both -- the
    /// founder's branch of the rule -- is judged alike.
    #[test]
    fn a_proposed_founding_is_judged_as_its_signed_founding_is(
        signers in proptest::collection::vec(0..2_usize, 1..3),
    ) {
        let register = Register::new(PROJECT);
        let (founder, other) = (key(), key());
        let keys = [&founder, &other];
        let chosen_keys: Vec<&PrivateKey> = signers.iter().map(|index| keys[*index]).collect();
        let founding = grant(&register, &founder, ANNA, Grants::full());
        judged_alike(&register, &founding, &chosen_keys)?;
    }
}

/// Verifies: CLI-060. Technique: partition. Oracle: specification.
///
/// Each refusal of who signs, beside the proposal that passes: the table
/// of `standing` (decision 0379 item 3).
#[test]
fn a_proposal_by_a_stranger_or_by_one_key_twice_is_refused_and_one_by_full_passes() {
    let mut office = Office::staffed();
    let laptop = office.admit(
        Subject::Device,
        "laptop-1",
        Some("berlin"),
        Role::Endpoint,
        None,
    );
    let lock = || bare(Kind::Lock, Subject::Device, laptop);
    let stranger = key();
    assert_eq!(
        office.register.judge(&lock().proposed(public(&stranger))),
        Err(Refusal::Stranger {
            fingerprint: public(&stranger).fingerprint()
        })
    );
    assert_eq!(
        office
            .register
            .judge(&proposed(lock(), &[&office.anna, &office.anna])),
        Err(Refusal::Twice {
            fingerprint: public(&office.anna).fingerprint()
        })
    );
    let signers = office
        .register
        .judge(&lock().proposed(public(&office.anna)))
        .expect("a lock by `full`");
    assert_eq!((signers.actor, signers.full), (Actor::Person(ANNA), true));
}

/// Verifies: CLI-060. Technique: partition. Oracle: specification.
///
/// A signed act's signatures are judged one by one, in their order, each
/// whole -- whether it holds, then whose it is -- so that the first one
/// refused says why: a stranger's before a signature that does not hold
/// refuses as a stranger, and one that does not hold before a stranger's
/// refuses as forged. A proposal's keys are judged in the same order.
#[test]
fn an_act_s_signatures_are_judged_in_their_order_and_the_first_refused_says_why() {
    let mut office = Office::staffed();
    let laptop = office.admit(
        Subject::Device,
        "laptop-1",
        Some("berlin"),
        Role::Endpoint,
        None,
    );
    let lock = bare(Kind::Lock, Subject::Device, laptop);
    let statement = lock.statement().expect("a statement").text();
    let stranger = key();
    let forged = Schemed::Ed25519(
        Signature::made(&office.anna, "atomos-register/unlock", statement.as_bytes())
            .expect("a signature in another namespace"),
    );
    // The stranger's signature, then the forged one after it -- and the
    // forged one before it.
    let by_stranger = signed(lock, &[&stranger]).text();
    let stranger_first = atomos_register::act::read(format!("{by_stranger}{forged}").as_bytes())
        .expect("a lock, a stranger's signature first");
    assert_eq!(
        office.register.judge(&stranger_first),
        Err(Refusal::Stranger {
            fingerprint: public(&stranger).fingerprint()
        })
    );
    let after = by_stranger
        .strip_prefix(statement.as_str())
        .expect("its statement first");
    let forged_first = atomos_register::act::read(format!("{statement}{forged}{after}").as_bytes())
        .expect("a lock, a forged signature first");
    assert_eq!(
        office.register.judge(&forged_first),
        Err(Refusal::Forged {
            fingerprint: public(&office.anna).fingerprint(),
            namespace: "atomos-register/lock".to_owned()
        })
    );
}
