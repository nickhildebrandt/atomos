// SPDX-License-Identifier: Apache-2.0

//! Verification at a position (decision 0349), partitioned over the
//! signers -- the first owner, a second owner, an administrator of a
//! scoped right, one removed before, one removed after, the recovery key, a
//! stranger -- the kinds and the four-eyes classes. The oracle is research
//! `project-store.md` §6.3 read with decisions 0060, 0096 and 0097: what
//! each test asserts is quoted from them in its comment.

mod common;

use atomos_brake::approval::Refusal;
use atomos_project_ledger::entry::{Appointed, Body, Seen};
use atomos_project_ledger::kind::Kind;
use atomos_project_ledger::rights::Admitter;
use atomos_project_ledger::verify::{Error, Party, State, verify};
use atomos_vault::administrator::rights::{Grant, Grants, Right, Scope};

use common::{
    Founded, Person, TODAY, act, admission, admitted, day, entry_on, fields, founded, holding,
    named, owner, signed,
};

/// What `result` refused, or a panic naming what it accepted.
fn refused<T: std::fmt::Debug>(result: Result<T, atomos_project_ledger::verify::Refused>) -> Error {
    match result {
        Ok(accepted) => panic!("accepted: {accepted:?}"),
        Err(refused) => refused.why,
    }
}

/// A project of two owners: the first, and a second the recovery key let
/// in, admitted two days before today so that each is the other's
/// co-signer.
fn two_owners() -> (Founded, Person, atomos_statement::Digest) {
    let mut founded = founded();
    let second = Person::new();
    let entry = entry_on(&founded.state, "2026-12-22", admission(&second, owner()));
    let id = founded
        .state
        .accept(&signed(
            &entry,
            &[&founded.owner.key, &founded.recovery.key],
        ))
        .expect("a second owner, by the first and the recovery key")
        .digest;
    (founded, second, id)
}

#[test]
fn a_state_by_default_is_the_empty_ledger_s() {
    // Technique: example; oracle: RFC 9162 -- the empty tree's root.
    let state = State::default();
    assert_eq!((state.position(), state.root()), (0, State::new().root()));
    assert!(state.rights().administrators().next().is_none());
}

#[test]
fn the_ledger_begins_with_its_first_owner_admitting_themselves() {
    // Technique: equivalence partitioning of the first entry; oracle:
    // decision 0060 -- "the project's first administrator admits
    // themselves" -- to `full` (decision 0096).
    let owner = Person::new();
    let mut state = State::new();
    let accepted = act(
        &mut state,
        admission(&owner, common::owner()),
        &[&owner.key],
    )
    .expect("the first owner");
    assert_eq!(accepted.position, 0);
    assert_eq!(
        accepted.signers,
        vec![Party::Administrator(accepted.digest)]
    );
    let admitted = state
        .rights()
        .administrator(&accepted.digest)
        .expect("admitted");
    assert_eq!(admitted.admitted_by, Admitter::Itself);
    assert_eq!(state.position(), 1);

    let another = Person::new();
    for (body, signers) in [
        (fields(Kind::IncidentOpen), vec![&owner.key]),
        (
            admission(&owner, holding(Right::Diagnostics)),
            vec![&owner.key],
        ),
        (admission(&owner, common::owner()), vec![&another.key]),
        (
            admission(&owner, common::owner()),
            vec![&owner.key, &another.key],
        ),
    ] {
        let error = refused(act(&mut State::new(), body, &signers));
        assert!(
            matches!(error, Error::Genesis),
            "{}",
            atomos_error::said(&error)
        );
    }
}

#[test]
fn an_entry_made_on_another_ledger_or_beyond_its_own_position_is_refused() {
    // Technique: boundary values of `after`; oracle: decision 0349 -- the
    // checkpoint an entry names is a prefix of the ledger at or below its
    // position, so an entry made on a fork is refused where it shows.
    let Founded {
        mut state, owner, ..
    } = founded();
    let mut entry = entry_on(&state, TODAY, fields(Kind::IncidentOpen));
    entry.after = Seen {
        size: 1,
        root: [7; 32],
    };
    let error = refused(state.accept(&signed(&entry, &[&owner.key])));
    assert!(
        matches!(error, Error::Fork { size: 1 }),
        "{}",
        atomos_error::said(&error)
    );
    entry.after = Seen {
        size: state.position() + 1,
        root: state.root(),
    };
    let error = refused(state.accept(&signed(&entry, &[&owner.key])));
    assert!(
        matches!(error, Error::Ahead { size: 3 }),
        "{}",
        atomos_error::said(&error)
    );
    // An earlier checkpoint of this ledger is one its actor may have seen.
    entry.after = Seen::empty();
    state
        .accept(&signed(&entry, &[&owner.key]))
        .expect("made on this ledger's empty checkpoint");
}

#[test]
fn the_same_statement_appended_again_is_refused_as_a_replay() {
    // Technique: state transition (a second append); oracle: an act is
    // one entry, so a statement already in the ledger is refused.
    let Founded {
        mut state, owner, ..
    } = founded();
    let entry = entry_on(&state, TODAY, fields(Kind::IncidentOpen));
    let bytes = signed(&entry, &[&owner.key]);
    let first = state.accept(&bytes).expect("once").position;
    let error = refused(state.accept(&bytes));
    assert!(
        matches!(error, Error::Replayed { first: at } if at == first),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn rights_at_position_an_administrator_removed_before_signs_nothing() {
    // Breaker of `store:rights-at-position` (research `project-store.md`
    // §11): an entry signed by an administrator removed at an earlier
    // position is refused; a replica that skipped the check would take it.
    // Technique: state transition; oracle: §6.3 -- "its signer holds the
    // right at the entry's position".
    let (mut founded, second, second_id) = two_owners();
    let incident = act(
        &mut founded.state,
        fields(Kind::IncidentOpen),
        &[&second.key],
    )
    .expect("signed while admitted");
    let removed_at = act(
        &mut founded.state,
        Body::Removal {
            administrator: second_id,
        },
        &[&founded.owner.key, &founded.recovery.key],
    )
    .expect("removed by four eyes")
    .position;
    let error = refused(act(
        &mut founded.state,
        fields(Kind::IncidentRecord),
        &[&second.key],
    ));
    assert!(
        matches!(&error, Error::Removed { administrator, removed, .. }
            if *administrator == second_id && *removed == removed_at),
        "{}",
        atomos_error::said(&error)
    );
    // What they signed while admitted stays where it stands: rights are a
    // function of the position, never of today.
    assert!(incident.position < removed_at);
    let (former, at) = founded.state.rights().former(&second_id).expect("former");
    assert_eq!((former.id, at), (second_id, removed_at));
}

#[test]
fn a_key_nobody_holds_signs_nothing() {
    // Technique: equivalence class (a stranger, as actor and as
    // co-signer); oracle: §6.3 -- every signer holds a right at the
    // position.
    let Founded {
        mut state, owner, ..
    } = founded();
    let stranger = Person::new();
    for signers in [vec![&stranger.key], vec![&owner.key, &stranger.key]] {
        let error = refused(act(&mut state, fields(Kind::IncidentOpen), &signers));
        assert!(
            matches!(&error, Error::Stranger { fingerprint } if *fingerprint == stranger.keyed.key.fingerprint()),
            "{}",
            atomos_error::said(&error)
        );
    }
}

#[test]
fn a_key_signs_only_on_its_days() {
    // Technique: boundary values of the key's days; oracle: decision 0060
    // -- a key signs from its `created` to the day before its `expires`.
    let Founded {
        mut state, owner, ..
    } = founded();
    // Its first day is the founding's: an entry is dated no earlier.
    for (on, holds) in [("2027-11-23", true), ("2027-11-24", false)] {
        let entry = entry_on(&state, on, fields(Kind::IncidentOpen));
        let result = state.accept(&signed(&entry, &[&owner.key]));
        if holds {
            result.expect(on);
        } else {
            let error = refused(result);
            assert!(
                matches!(error, Error::Day { .. }),
                "{on}: {}",
                atomos_error::said(&error)
            );
        }
    }
}

#[test]
fn each_kind_s_actor_holds_the_right_its_kind_asks() {
    // Technique: decision table over signers x kinds; oracle: decision
    // 0096 -- publishing, the administrators, the recovery key and the
    // vault are `full`'s; Q-486 -- a device's acts `enrol`'s, its
    // revocation `lock`'s; decision 0083 -- an incident's events any
    // administrator's.
    let (mut founded, _, _) = two_owners();
    let rollout = Person::new();
    let enrol = Person::new();
    let lock = Person::new();
    let both = [&founded.owner.key, &founded.recovery.key];
    let rollout_id = admitted(&mut founded.state, &rollout, holding(Right::Rollout), &both);
    admitted(&mut founded.state, &enrol, holding(Right::Enrol), &both);
    admitted(&mut founded.state, &lock, holding(Right::Lock), &both);
    let state = &mut founded.state;
    for kind in [Kind::VaultWrite, Kind::Erase] {
        let error = refused(act(state, fields(kind), &[&rollout.key]));
        assert!(
            matches!(error, Error::Right { kind: refused_kind, .. } if refused_kind == kind),
            "{kind}"
        );
    }
    let error = refused(act(
        state,
        Body::Version {
            parent: None,
            tree: named("a tree"),
            message: "a version".to_owned(),
        },
        &[&rollout.key],
    ));
    assert!(
        atomos_error::said(&error).contains("`full`"),
        "{}",
        atomos_error::said(&error)
    );
    let error = refused(act(
        state,
        fields(Kind::DirectoryAdmission),
        &[&rollout.key],
    ));
    assert!(
        atomos_error::said(&error).contains("`enrol`"),
        "{}",
        atomos_error::said(&error)
    );
    let error = refused(act(state, fields(Kind::DirectoryRevocation), &[&enrol.key]));
    assert!(
        atomos_error::said(&error).contains("`lock`"),
        "{}",
        atomos_error::said(&error)
    );
    // A device's acts want four eyes of their holders: `enrol`'s with an
    // owner, `lock`'s with an owner.
    act(
        state,
        fields(Kind::DirectoryAdmission),
        &[&enrol.key, &founded.owner.key],
    )
    .expect("enrol's, with an owner's eyes");
    act(
        state,
        fields(Kind::DirectoryRevocation),
        &[&lock.key, &founded.owner.key],
    )
    .expect("lock's, with an owner's eyes");
    act(state, fields(Kind::IncidentOpen), &[&rollout.key]).expect("any administrator's");
    // A renewal is the named administrator's own.
    let renewed = Person::new();
    let error = refused(act(
        state,
        Body::Renewal {
            administrator: rollout_id,
            key: renewed.keyed.clone(),
        },
        &[&founded.owner.key],
    ));
    assert!(
        atomos_error::said(&error).contains("own key"),
        "{}",
        atomos_error::said(&error)
    );
    let error = refused(act(state, fields(Kind::LockRaise), &[&founded.owner.key]));
    assert!(
        matches!(
            error,
            Error::Plane {
                kind: Kind::LockRaise
            }
        ),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_right_held_on_chosen_machines_signs_no_act_of_the_project() {
    // Technique: boundary of scope; oracle: decision 0096 -- a right is
    // held on the project, machines or sites; the ledger's acts act on the
    // project, so only the project's scope signs them.
    let (mut founded, _, _) = two_owners();
    let scoped = Person::new();
    let appointed = atomos_project_ledger::entry::Appointed {
        external: true,
        grants: atomos_vault::administrator::rights::Grants::new(vec![
            atomos_vault::administrator::rights::Grant {
                right: Right::Enrol,
                scope: atomos_vault::administrator::rights::Scope::Machines(
                    ["gw".to_owned()].into(),
                ),
            },
        ])
        .expect("a grant"),
    };
    admitted(
        &mut founded.state,
        &scoped,
        appointed,
        &[&founded.owner.key, &founded.recovery.key],
    );
    let error = refused(act(
        &mut founded.state,
        fields(Kind::DirectoryAdmission),
        &[&scoped.key, &founded.owner.key],
    ));
    assert!(
        matches!(error, Error::Right { .. }),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_second_administrator_is_let_in_by_the_recovery_key_where_one_owner_is() {
    // Technique: decision table of decision 0097's consents; oracle: "an
    // administrator added, where one is trusted: the recovery key: four
    // eyes begin there".
    let Founded {
        mut state,
        owner,
        recovery,
        ..
    } = founded();
    let second = Person::new();
    let error = refused(act(
        &mut state,
        admission(&second, holding(Right::Diagnostics)),
        &[&owner.key],
    ));
    assert!(
        matches!(
            error,
            Error::Consent {
                kind: Kind::Admission,
                why: Refusal::Recovery { .. },
                ..
            }
        ),
        "{}",
        atomos_error::said(&error)
    );
    let accepted = act(
        &mut state,
        admission(&second, holding(Right::Diagnostics)),
        &[&owner.key, &recovery.key],
    )
    .expect("with the recovery key");
    assert_eq!(accepted.signers[1], Party::Recovery);
    // Every entry the recovery key signs is a use of it, recorded.
    let uses = state.rights().uses();
    assert_eq!(uses.len(), 1);
    assert_eq!(
        (uses[0].entry, uses[0].acknowledged),
        (accepted.digest, None)
    );
}

#[test]
fn before_a_recovery_key_is_vouched_for_its_owner_admits_nobody() {
    // Technique: state transition; oracle: decision 0097 -- an
    // administrator added where one is trusted wants the recovery key. So
    // the first recovery key is always vouched for by a lone owner, and its
    // consent, counted, never stands in for four eyes.
    let mut state = State::new();
    let owner = Person::new();
    act(
        &mut state,
        admission(&owner, common::owner()),
        &[&owner.key],
    )
    .expect("the first owner admits themselves");
    let second = Person::new();
    for appointed in [common::owner(), holding(Right::Diagnostics)] {
        let error = refused(act(
            &mut state,
            admission(&second, appointed),
            &[&owner.key],
        ));
        assert!(
            matches!(
                error,
                Error::Consent {
                    kind: Kind::Admission,
                    why: Refusal::Recovery { .. },
                    ..
                }
            ),
            "{}",
            atomos_error::said(&error)
        );
    }
    assert_eq!(state.rights().administrators().count(), 1);
    assert!(state.rights().recovery().is_none());
}

#[test]
fn whom_a_grant_names_is_no_witness_of_it() {
    // Technique: decision table; oracle: decision 0097 -- four eyes are two
    // competent administrators, and decision 0096 -- a competent co-signer
    // holds the right the act uses. The one a grant gives to does not count
    // towards its own grant's eyes.
    let (mut founded, second, _) = two_owners();
    // Admitted two days before by the second owner, so that the helper is
    // no administrator the first added in the last day: only competence
    // keeps them out.
    let helper = Person::new();
    let admitting = entry_on(
        &founded.state,
        "2026-12-22",
        admission(&helper, holding(Right::Diagnostics)),
    );
    let helper_id = founded
        .state
        .accept(&signed(&admitting, &[&second.key, &founded.owner.key]))
        .expect("a helper, by both owners")
        .digest;
    let grant = || Body::Grant {
        administrator: helper_id,
        appointed: holding(Right::Lock),
    };
    let error = refused(act(
        &mut founded.state,
        grant(),
        &[&founded.owner.key, &helper.key],
    ));
    assert!(
        matches!(
            error,
            Error::Consent {
                kind: Kind::Grant,
                why: Refusal::Short { .. },
                ..
            }
        ),
        "{}",
        atomos_error::said(&error)
    );
    act(
        &mut founded.state,
        grant(),
        &[&founded.owner.key, &second.key],
    )
    .expect("with the second owner's eyes");
}

#[test]
fn where_several_owners_are_an_act_wants_a_co_signer_the_actor_did_not_add_lately() {
    // Technique: decision table; oracle: decision 0097 -- four eyes are
    // "two administrators ..., of whom one at least is a co-signer: not the
    // actor, and no administrator the actor added in the last day".
    let (mut founded, second, _) = two_owners();
    let third = Person::new();
    let state = &mut founded.state;
    let error = refused(act(
        state,
        admission(&third, owner()),
        &[&founded.owner.key],
    ));
    assert!(
        matches!(
            error,
            Error::Consent {
                why: Refusal::Short { .. },
                ..
            }
        ),
        "{}",
        atomos_error::said(&error)
    );
    admitted(state, &third, owner(), &[&founded.owner.key, &second.key]);
    // `third` was added today by the first owner: no second pair of eyes
    // for the first owner's acts today.
    let fourth = Person::new();
    let error = refused(act(
        state,
        admission(&fourth, owner()),
        &[&founded.owner.key, &third.key],
    ));
    assert!(
        matches!(
            error,
            Error::Consent {
                why: Refusal::Uninvolved { .. },
                ..
            }
        ),
        "{}",
        atomos_error::said(&error)
    );
    // The recovery key gives every consent alone.
    act(state, admission(&fourth, owner()), &[&founded.recovery.key])
        .expect("the recovery key, alone");
}

#[test]
fn removing_another_wants_four_eyes_and_removing_oneself_is_a_response() {
    // Technique: decision table; oracle: decision 0097 -- another removed
    // "with several: four eyes"; "one's own key revoked ...: a response:
    // counted ..., never blocked"; decision 0096 -- "removing oneself needs
    // nobody".
    let (mut founded, second, second_id) = two_owners();
    let state = &mut founded.state;
    let error = refused(act(
        state,
        Body::Removal {
            administrator: second_id,
        },
        &[&founded.owner.key],
    ));
    assert!(
        matches!(error, Error::Consent { .. }),
        "{}",
        atomos_error::said(&error)
    );
    let scoped = Person::new();
    let scoped_id = admitted(
        state,
        &scoped,
        holding(Right::Diagnostics),
        &[&founded.owner.key, &second.key],
    );
    act(
        state,
        Body::Removal {
            administrator: scoped_id,
        },
        &[&scoped.key],
    )
    .expect("a scoped administrator leaves alone");
    let error = refused(act(
        state,
        Body::Removal {
            administrator: scoped_id,
        },
        &[&founded.owner.key, &second.key],
    ));
    assert!(
        matches!(error, Error::Unknown { .. }),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_key_is_renewed_by_the_key_before_within_its_days_and_its_grace() {
    // Technique: state transition and boundary values; oracle: decision
    // 0060 -- renewed by the key before, "from its `created` to the day
    // before its `expires`, or the `GRACE` of thirty days after"; a key
    // good for a year at most, renewed no earlier than the key before, in
    // the list once.
    let Founded {
        mut state,
        owner,
        owner_id,
        recovery,
        ..
    } = founded();
    let late = Person::made("2027-12-20");
    let mut renewal = |on: &str, key: &atomos_project_ledger::entry::Keyed| {
        let entry = entry_on(
            &state,
            on,
            Body::Renewal {
                administrator: owner_id,
                key: key.clone(),
            },
        );
        state.accept(&signed(&entry, &[&owner.key]))
    };
    // A year and thirty days after its making, the key renews no more.
    let error = refused(renewal("2027-12-24", &late.keyed));
    assert!(
        matches!(error, Error::Day { .. }),
        "{}",
        atomos_error::said(&error)
    );
    let mut long = late.keyed.clone();
    long.expires = long.created.years_later(1).days_later(1);
    let error = refused(renewal("2027-12-23", &long));
    assert!(
        matches!(error, Error::Days { .. }),
        "{}",
        atomos_error::said(&error)
    );
    let error = refused(renewal("2027-12-23", &recovery.keyed));
    assert!(
        matches!(error, Error::Held { .. }),
        "{}",
        atomos_error::said(&error)
    );
    renewal("2027-12-23", &late.keyed).expect("within the grace");
    assert_eq!(
        state
            .rights()
            .administrator(&owner_id)
            .expect("an owner")
            .key,
        late.keyed
    );
    // The key before signs nothing any more: it is no administrator's.
    let entry = entry_on(&state, "2027-12-23", fields(Kind::IncidentOpen));
    let error = refused(state.accept(&signed(&entry, &[&owner.key])));
    assert!(
        matches!(error, Error::Stranger { .. }),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_new_key_is_new_to_the_project_and_made_on_no_day_to_come() {
    // Technique: boundary values; oracle: decision 0060 -- "every key is
    // good for a year at most, made on no day to come ...: a key is in the
    // list once".
    let Founded {
        mut state,
        owner,
        recovery,
        ..
    } = founded();
    let error = refused(act(
        &mut state,
        admission(&owner, holding(Right::Diagnostics)),
        &[&owner.key, &recovery.key],
    ));
    assert!(
        matches!(error, Error::Held { .. }),
        "{}",
        atomos_error::said(&error)
    );
    let tomorrow = Person::made("2026-12-25");
    let error = refused(act(
        &mut state,
        admission(&tomorrow, holding(Right::Diagnostics)),
        &[&owner.key, &recovery.key],
    ));
    assert!(
        matches!(error, Error::Days { .. }),
        "{}",
        atomos_error::said(&error)
    );
    let replaced = Person::made("2026-12-25");
    let error = refused(act(
        &mut state,
        Body::RecoveryKey {
            key: replaced.keyed.key.clone(),
            created: replaced.keyed.created,
        },
        &[&owner.key, &recovery.key],
    ));
    assert!(
        matches!(error, Error::Future { .. }),
        "{}",
        atomos_error::said(&error)
    );
    let error = refused(act(
        &mut state,
        Body::RecoveryKey {
            key: owner.keyed.key.clone(),
            created: owner.keyed.created,
        },
        &[&owner.key, &recovery.key],
    ));
    assert!(
        matches!(error, Error::Held { .. }),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn the_recovery_key_is_replaced_as_an_administrator_is_added() {
    // Technique: decision table; oracle: decision 0097 -- "the recovery
    // key replaced, added or removed: as an administrator added".
    let Founded {
        mut state,
        owner,
        recovery,
        ..
    } = founded();
    let next = Person::new();
    let body = || Body::RecoveryKey {
        key: next.keyed.key.clone(),
        created: next.keyed.created,
    };
    let error = refused(act(&mut state, body(), &[&owner.key]));
    assert!(
        matches!(error, Error::Consent { .. }),
        "{}",
        atomos_error::said(&error)
    );
    act(&mut state, body(), &[&owner.key, &recovery.key]).expect("with the key replaced");
    let error = refused(act(
        &mut state,
        fields(Kind::IncidentOpen),
        &[&recovery.key],
    ));
    assert!(
        matches!(error, Error::Stranger { .. }),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(
        state.rights().recovery().expect("a recovery key").key,
        next.keyed.key
    );
}

#[test]
fn an_entry_is_dated_no_earlier_than_the_one_before() {
    // Technique: boundary values of the day; oracle: decision 0349 -- the
    // days of a ledger's entries never go back, so that no key signs before
    // its days or after them by a day written back, and nobody added
    // lately ages by one.
    let Founded {
        mut state,
        owner,
        recovery,
        ..
    } = founded();
    act(&mut state, fields(Kind::IncidentOpen), &[&owner.key]).expect("today");
    for signer in [&owner.key, &recovery.key] {
        let entry = entry_on(&state, "2026-12-23", fields(Kind::IncidentRecord));
        let error = refused(state.accept(&signed(&entry, &[signer])));
        assert!(
            matches!(error, Error::Earlier { .. }),
            "{}",
            atomos_error::said(&error)
        );
    }
    act(&mut state, fields(Kind::IncidentRecord), &[&owner.key]).expect("the same day");
    assert_eq!(state.position(), 4);
}

#[test]
fn an_owner_let_in_with_the_recovery_key_s_co_signature_came_through_its_use() {
    // Technique: state transition; oracle: decision 0060 -- an
    // acknowledger is admitted "neither through the one it admitted nor
    // through another use nobody independent acknowledged"; every entry
    // the recovery key signs, as actor or co-signer, is a use.
    let (mut founded, second, second_id) = two_owners();
    let through = founded
        .state
        .rights()
        .administrator(&second_id)
        .expect("admitted")
        .through
        .expect("through a use");
    let later = Person::new();
    let again = act(
        &mut founded.state,
        admission(&later, holding(Right::Diagnostics)),
        &[&founded.recovery.key],
    )
    .expect("the recovery key admits alone");
    let acknowledgement = |of: atomos_statement::Digest| Body::RecoveryAcknowledgement {
        entry: of,
        because: "a key lost".to_owned(),
    };
    let error = refused(act(
        &mut founded.state,
        acknowledgement(again.digest),
        &[&second.key, &founded.owner.key],
    ));
    assert!(
        matches!(error, Error::Dependent),
        "{}",
        atomos_error::said(&error)
    );
    let first_use = founded.state.rights().uses()[0];
    assert_eq!(first_use.position, through);
    act(
        &mut founded.state,
        acknowledgement(first_use.entry),
        &[&founded.owner.key, &second.key],
    )
    .expect("the first owner is independent of it");
    act(
        &mut founded.state,
        acknowledgement(again.digest),
        &[&second.key, &founded.owner.key],
    )
    .expect("its use acknowledged, the second owner is independent");
}

#[test]
fn a_use_of_the_recovery_key_is_acknowledged_only_by_an_owner_independent_of_it() {
    // Technique: state transition; oracle: decision 0060 -- the
    // acknowledgement is by "an administrator admitted independently of
    // the use: whose admission leads back neither through the one it
    // admitted nor through another use nobody independent acknowledged".
    let Founded {
        mut state,
        owner,
        recovery,
        ..
    } = founded();
    let rescued = Person::new();
    let used = act(
        &mut state,
        admission(&rescued, common::owner()),
        &[&recovery.key],
    )
    .expect("the recovery key admits alone");
    let rescued_id = used.digest;
    assert_eq!(
        state
            .rights()
            .administrator(&rescued_id)
            .expect("admitted")
            .admitted_by,
        Admitter::Recovery(used.position)
    );
    let error = refused(act(
        &mut state,
        Body::RecoveryAcknowledgement {
            entry: used.digest,
            because: "admitted by it".to_owned(),
        },
        &[&rescued.key, &owner.key],
    ));
    assert!(
        matches!(error, Error::Dependent),
        "{}",
        atomos_error::said(&error)
    );
    let error = refused(act(
        &mut state,
        Body::RecoveryAcknowledgement {
            entry: named("no use"),
            because: "nothing".to_owned(),
        },
        &[&owner.key, &rescued.key],
    ));
    assert!(
        matches!(error, Error::Acknowledged { .. }),
        "{}",
        atomos_error::said(&error)
    );
    act(
        &mut state,
        Body::RecoveryAcknowledgement {
            entry: used.digest,
            because: "the owner lost their key on a journey".to_owned(),
        },
        &[&owner.key, &rescued.key],
    )
    .expect("the first owner is independent of it");
    assert!(state.rights().uses()[0].acknowledged.is_some());
    // Acknowledged, the rescued owner is independent of a later use.
    let later = Person::new();
    let again = act(
        &mut state,
        admission(&later, common::owner()),
        &[&recovery.key],
    )
    .expect("a second use");
    act(
        &mut state,
        Body::RecoveryAcknowledgement {
            entry: again.digest,
            because: "the same journey".to_owned(),
        },
        &[&rescued.key, &owner.key],
    )
    .expect("independent once its own use was acknowledged");
    let error = refused(act(
        &mut state,
        Body::RecoveryAcknowledgement {
            entry: again.digest,
            because: "twice".to_owned(),
        },
        &[&owner.key, &rescued.key],
    ));
    assert!(
        matches!(error, Error::Acknowledged { .. }),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_version_is_approved_by_another_who_saw_it_and_published_onto_the_last() {
    // Technique: state transition through proposal, approval and
    // publication; oracle: research `project-store.md` §6.3, §6.4 and
    // Q-358 as amended (Q-480) -- "with two or more administrators every
    // publication needs a second administrator's signature" over the
    // plan; an approval is a second administrator's; publish "only onto
    // the current published version (fast-forward)".
    let (mut founded, second, _) = two_owners();
    let state = &mut founded.state;
    let plan = named("the plan");
    let version = act(
        state,
        Body::Version {
            parent: None,
            tree: named("a tree"),
            message: "a version".to_owned(),
        },
        &[&founded.owner.key],
    )
    .expect("a proposal")
    .digest;
    let error = refused(act(
        state,
        Body::Approval { version, plan },
        &[&founded.owner.key],
    ));
    assert!(
        matches!(error, Error::Author),
        "{}",
        atomos_error::said(&error)
    );
    // An approval made before the version was appended did not see it.
    let mut unseen = entry_on(state, TODAY, Body::Approval { version, plan });
    unseen.after = Seen::empty();
    let error = refused(state.accept(&signed(&unseen, &[&second.key])));
    assert!(
        matches!(error, Error::Unseen { .. }),
        "{}",
        atomos_error::said(&error)
    );
    let error = refused(act(
        state,
        Body::Approval {
            version: named("no version"),
            plan,
        },
        &[&second.key],
    ));
    assert!(
        matches!(error, Error::Unknown { .. }),
        "{}",
        atomos_error::said(&error)
    );
    let approval = act(state, Body::Approval { version, plan }, &[&second.key])
        .expect("the second owner approves")
        .digest;
    let publish = |approvals: Vec<_>, plan| Body::Publish {
        version,
        plan,
        approvals,
    };
    let error = refused(act(state, publish(Vec::new(), plan), &[&founded.owner.key]));
    assert!(
        matches!(error, Error::Consent { .. }),
        "{}",
        atomos_error::said(&error)
    );
    // The approvals give the four eyes; one of them names no approval.
    let error = refused(act(
        state,
        publish(vec![approval, named("none")], plan),
        &[&founded.owner.key],
    ));
    assert!(
        matches!(error, Error::Unknown { .. }),
        "{}",
        atomos_error::said(&error)
    );
    act(state, publish(vec![approval], plan), &[&founded.owner.key]).expect("published");
    assert_eq!(state.published(), Some(&version));
    // The same version again is no longer onto the version published.
    let error = refused(act(
        state,
        publish(vec![approval], plan),
        &[&founded.owner.key],
    ));
    assert!(
        matches!(error, Error::Behind { .. }),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn approval_bound_a_rebased_proposal_is_not_published_with_its_former_approvals() {
    // Breaker of `store:approval-bound` (research `project-store.md`
    // §11): approvals are bound to the version and the plan, so a
    // publication carrying an approval of another plan or version is
    // refused. Technique: equivalence classes of a mismatch; oracle: §6.5
    // -- "a rebased proposal needs new ones".
    let (mut founded, second, _) = two_owners();
    let state = &mut founded.state;
    let tree = named("a tree");
    let first = act(
        state,
        Body::Version {
            parent: None,
            tree,
            message: "a version".to_owned(),
        },
        &[&founded.owner.key],
    )
    .expect("a proposal")
    .digest;
    let rebased = act(
        state,
        Body::Version {
            parent: None,
            tree: named("the tree rebased"),
            message: "a version".to_owned(),
        },
        &[&founded.owner.key],
    )
    .expect("the proposal rebased")
    .digest;
    let plan = named("the plan");
    let approval = act(
        state,
        Body::Approval {
            version: first,
            plan,
        },
        &[&second.key],
    )
    .expect("approved")
    .digest;
    for (version, plan) in [(rebased, plan), (first, named("another plan"))] {
        let error = refused(act(
            state,
            Body::Publish {
                version,
                plan,
                approvals: vec![approval],
            },
            &[&founded.owner.key],
        ));
        assert!(
            matches!(error, Error::Elsewhere { .. }),
            "{}",
            atomos_error::said(&error)
        );
    }
    let error = refused(act(
        state,
        Body::Version {
            parent: Some(named("no version")),
            tree,
            message: "a version".to_owned(),
        },
        &[&founded.owner.key],
    ));
    assert!(
        matches!(error, Error::Unknown { .. }),
        "{}",
        atomos_error::said(&error)
    );
    act(
        state,
        Body::Version {
            parent: Some(first),
            tree,
            message: "a version".to_owned(),
        },
        &[&founded.owner.key],
    )
    .expect("stacked on an open proposal");
}

#[test]
fn appointing_full_to_an_administrator_who_lacks_it_is_an_administrator_added() {
    // Technique: decision table; oracle: decision 0097 -- the consent of
    // an administrator added, where an owner is made; four eyes for
    // another's grant where several are.
    let Founded {
        mut state,
        owner,
        recovery,
        ..
    } = founded();
    let helper = Person::new();
    let helper_id = admitted(
        &mut state,
        &helper,
        holding(Right::Diagnostics),
        &[&owner.key, &recovery.key],
    );
    let grant = |appointed| Body::Grant {
        administrator: helper_id,
        appointed,
    };
    let error = refused(act(&mut state, grant(common::owner()), &[&owner.key]));
    assert!(
        matches!(
            error,
            Error::Consent {
                why: Refusal::Recovery { .. },
                ..
            }
        ),
        "{}",
        atomos_error::said(&error)
    );
    act(&mut state, grant(holding(Right::Lock)), &[&owner.key]).expect("one owner re-appoints");
    act(
        &mut state,
        grant(common::owner()),
        &[&owner.key, &recovery.key],
    )
    .expect("made an owner with the recovery key");
    assert_eq!(state.rights().holding(Right::Full), 2);
    let error = refused(act(
        &mut state,
        Body::Grant {
            administrator: named("nobody"),
            appointed: holding(Right::Lock),
        },
        &[&owner.key, &recovery.key],
    ));
    assert!(
        matches!(error, Error::Unknown { .. }),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn an_entry_whose_bytes_are_not_its_one_way_of_writing_is_refused() {
    // Technique: equivalence classes of a form departed from; oracle:
    // decision 0349 -- a statement is written in one way, and an entry of
    // another ledger or kind is none of this one.
    let Founded {
        mut state, owner, ..
    } = founded();
    let entry = entry_on(&state, TODAY, fields(Kind::IncidentOpen));
    let bytes = signed(&entry, &[&owner.key]);
    let error = refused(state.accept(b"no statement\n"));
    assert!(
        matches!(error, Error::Form(_)),
        "{}",
        atomos_error::said(&error)
    );
    let armour = String::from_utf8(bytes.clone()).expect("text");
    // The armour's reader passes over a blank line, as Git's indented
    // signatures ask; the entry is written without one.
    let wrapped = armour.replacen(
        "-----BEGIN SSH SIGNATURE-----\n",
        "-----BEGIN SSH SIGNATURE-----\n\n",
        1,
    );
    let error = refused(state.accept(wrapped.as_bytes()));
    assert!(
        matches!(error, Error::Form(atomos_statement::Error::Written)),
        "{}",
        atomos_error::said(&error)
    );
    let other = atomos_statement::Statement::new(
        atomos_statement::Namespace::new("atomos-other", "act").expect("a namespace"),
        Vec::new(),
    );
    let other = atomos_statement::Signed::made(other, &owner.key)
        .expect("signed")
        .bytes();
    let error = refused(state.accept(&other));
    assert!(
        matches!(error, Error::Entry(_)),
        "{}",
        atomos_error::said(&error)
    );
    // A signature that is not over its statement.
    let changed = armour.replacen("what the row will type", "what the row will tipe", 1);
    let error = refused(state.accept(changed.as_bytes()));
    assert!(
        matches!(error, Error::Signature(_)),
        "{}",
        atomos_error::said(&error)
    );
    state.accept(&bytes).expect("as it was signed");
}

#[test]
fn verify_judges_every_entry_in_order_and_names_the_first_refused() {
    // Technique: state transition over a whole ledger; oracle: §6.3 --
    // "verification is a pure function of the ledger".
    let owner = Person::new();
    let mut made = State::new();
    let first = signed(
        &entry_on(&made, TODAY, admission(&owner, common::owner())),
        &[&owner.key],
    );
    made.accept(&first).expect("the first owner");
    let second = signed(
        &entry_on(&made, TODAY, fields(Kind::IncidentOpen)),
        &[&owner.key],
    );
    let ledger = [first.clone(), second.clone(), second];
    let state = verify(ledger[..2].iter().map(Vec::as_slice)).expect("it holds");
    assert_eq!(state.position(), 2);
    let refused = verify(ledger.iter().map(Vec::as_slice)).expect_err("the replay");
    assert_eq!(refused.position, 2);
    assert!(
        atomos_error::said(&refused).starts_with("entry 2 does not hold"),
        "{}",
        atomos_error::said(&refused)
    );
    assert_eq!(day(TODAY).to_string(), TODAY);
}

#[test]
fn an_entry_openssh_signed_over_the_canonical_bytes_holds() {
    // Technique: differential, against another implementation; oracle:
    // OpenSSH's `ssh-keygen -Y sign` (PROTOCOL.sshsig), which decision
    // 0060 holds an administrator's signature to. The fixture is a first
    // owner's admission of themselves, its statement written by hand in the
    // form of decision 0349 and signed by OpenSSH 10.0:
    //
    //   ssh-keygen -t ed25519 -N "" -C "" -f key
    //   ssh-keygen -Y sign -n atomos-project/admin.admit -f key admit.txt
    //
    // then `signature ed25519` and the armour appended to the statement.
    let bytes = include_bytes!("fixtures/openssh/genesis.entry");
    let mut state = State::new();
    let accepted = state
        .accept(bytes)
        .expect("OpenSSH's signature over the canonical bytes");
    assert_eq!(accepted.entry.kind(), Kind::Admission);
    assert_eq!(state.rights().holding(Right::Full), 1);
}

#[test]
fn a_first_owner_s_key_out_of_its_days_founds_nothing() {
    // Technique: boundary value; oracle: decision 0060 -- a key signs to
    // the day before its `expires`, the first entry's key as any other.
    let mut owner = Person::new();
    owner.keyed.expires = day("2026-12-24");
    let mut state = State::new();
    let error = refused(act(
        &mut state,
        admission(&owner, common::owner()),
        &[&owner.key],
    ));
    assert!(
        matches!(error, Error::Day { .. }),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(state.position(), 0);
}

#[test]
fn the_recovery_key_alone_signs_no_act_of_an_administrator() {
    // Technique: decision table (an administrator's kind, the recovery key
    // as actor); oracle: decision 0349's catalogue -- incidents are any
    // administrator's, and the recovery key is no administrator.
    let Founded {
        mut state,
        recovery,
        ..
    } = founded();
    let error = refused(act(
        &mut state,
        fields(Kind::IncidentOpen),
        &[&recovery.key],
    ));
    assert!(
        matches!(
            error,
            Error::Right {
                needs: "an administrator of the project",
                ..
            }
        ),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_publication_of_a_version_nobody_proposed_is_refused() {
    // Technique: equivalence class (an unknown version); oracle: research
    // `project-store.md` §6.4 -- a publication names a version proposed.
    let Founded {
        mut state, owner, ..
    } = founded();
    let error = refused(act(
        &mut state,
        Body::Publish {
            version: named("no version"),
            plan: named("a plan"),
            approvals: Vec::new(),
        },
        &[&owner.key],
    ));
    assert!(
        matches!(
            error,
            Error::Unknown {
                what: "the version",
                ..
            }
        ),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn the_owner_who_vouched_for_the_recovery_key_is_removed_only_once_it_is_replaced() {
    // Technique: state transition; oracle: decision 0060 -- "the
    // administrator who vouched for the current key is removed only with
    // the key replaced: they may hold its paper".
    let (mut founded, second, _) = two_owners();
    let removal = || Body::Removal {
        administrator: founded.owner_id,
    };
    let error = refused(act(
        &mut founded.state,
        removal(),
        &[&second.key, &founded.owner.key],
    ));
    assert!(
        matches!(error, Error::Voucher { vouched: 1 }),
        "{}",
        atomos_error::said(&error)
    );
    let next = Person::new();
    act(
        &mut founded.state,
        Body::RecoveryKey {
            key: next.keyed.key.clone(),
            created: next.keyed.created,
        },
        &[&second.key, &founded.recovery.key],
    )
    .expect("the key replaced by the second owner");
    act(
        &mut founded.state,
        removal(),
        &[&second.key, &founded.owner.key],
    )
    .expect("the first owner removed, the key they vouched for replaced");
}

#[test]
fn a_publication_s_four_eyes_are_its_approvals_never_a_co_signature() {
    // Technique: decision table; oracle: decision 0349 -- four eyes as
    // approval entries are taken for publishing, an approval proving what
    // its approver saw (research `project-store.md` §6.7).
    let (mut founded, second, _) = two_owners();
    let version = act(
        &mut founded.state,
        Body::Version {
            parent: None,
            tree: named("a tree"),
            message: "a version".to_owned(),
        },
        &[&founded.owner.key],
    )
    .expect("proposed")
    .digest;
    let publish = |approvals| Body::Publish {
        version,
        plan: named("a plan"),
        approvals,
    };
    let error = refused(act(
        &mut founded.state,
        publish(Vec::new()),
        &[&founded.owner.key, &second.key],
    ));
    assert!(
        matches!(
            error,
            Error::Consent {
                kind: Kind::Publish,
                ..
            }
        ),
        "{}",
        atomos_error::said(&error)
    );
    let approval = act(
        &mut founded.state,
        Body::Approval {
            version,
            plan: named("a plan"),
        },
        &[&second.key],
    )
    .expect("approved")
    .digest;
    act(
        &mut founded.state,
        publish(vec![approval]),
        &[&founded.owner.key],
    )
    .expect("published with its approval");
}

#[test]
fn an_acknowledgement_is_withdrawn_with_the_owner_who_signed_it() {
    // Technique: state transition; oracle: decision 0060 -- "an
    // acknowledgement, a person's word that a use was right, is withdrawn
    // with them".
    let (mut founded, second, _) = two_owners();
    let acknowledgement = |of| Body::RecoveryAcknowledgement {
        entry: of,
        because: "a key lost".to_owned(),
    };
    // The second owner came in through the first use; the first owner
    // acknowledges it.
    let first_use = founded.state.rights().uses()[0].entry;
    act(
        &mut founded.state,
        acknowledgement(first_use),
        &[&founded.owner.key],
    )
    .expect("the first owner is independent of it");
    let third = Person::new();
    let third_id = admitted(
        &mut founded.state,
        &third,
        common::owner(),
        &[&founded.owner.key, &second.key],
    );
    let later = Person::new();
    let used = act(
        &mut founded.state,
        admission(&later, holding(Right::Diagnostics)),
        &[&founded.recovery.key],
    )
    .expect("a second use")
    .digest;
    act(&mut founded.state, acknowledgement(used), &[&third.key])
        .expect("the third owner is independent of it");
    act(
        &mut founded.state,
        Body::Removal {
            administrator: third_id,
        },
        &[&founded.owner.key, &second.key],
    )
    .expect("the third owner removed");
    let waiting = founded.state.rights().uses()[1];
    assert_eq!((waiting.entry, waiting.acknowledged), (used, None));
    act(&mut founded.state, acknowledgement(used), &[&second.key])
        .expect("acknowledged again, by an owner still there");
}

#[test]
fn an_owner_who_admitted_somebody_leaves_only_with_four_eyes() {
    // Technique: decision table; oracle: decision 0096 -- "removing
    // oneself needs nobody, where one admitted nobody, founded nothing and
    // signed nothing of the recovery key".
    let (mut founded, second, second_id) = two_owners();
    admitted(
        &mut founded.state,
        &Person::new(),
        holding(Right::Diagnostics),
        &[&second.key, &founded.owner.key],
    );
    let leaving = || Body::Removal {
        administrator: second_id,
    };
    let error = refused(act(&mut founded.state, leaving(), &[&second.key]));
    assert!(
        matches!(
            error,
            Error::Consent {
                kind: Kind::Removal,
                ..
            }
        ),
        "{}",
        atomos_error::said(&error)
    );
    act(
        &mut founded.state,
        leaving(),
        &[&second.key, &founded.owner.key],
    )
    .expect("with a second pair of eyes");
}

/// A project of every class of signer: two owners, an administrator
/// holding `enrol` and `lock` on the project, one removed, a stranger and
/// the recovery key -- and a version proposed by the second owner,
/// approved by the first.
struct Partition {
    state: State,
    owner: Person,
    second: Person,
    scoped: Person,
    removed: Person,
    stranger: Person,
    recovery: Person,
    owner_id: atomos_statement::Digest,
    second_id: atomos_statement::Digest,
    scoped_id: atomos_statement::Digest,
    version: atomos_statement::Digest,
    approval: atomos_statement::Digest,
    used: atomos_statement::Digest,
}

/// `body` accepted on `day`, signed by `signers`: its digest.
fn held(state: &mut State, on: &str, body: Body, signers: &[&Person]) -> atomos_statement::Digest {
    let keys: Vec<_> = signers.iter().map(|person| &person.key).collect();
    state
        .accept(&signed(&entry_on(state, on, body), &keys))
        .expect("it holds")
        .digest
}

/// The partition's project, two days before today.
fn partition() -> Partition {
    let (founded, second, second_id) = two_owners();
    let Founded {
        mut state,
        owner,
        owner_id,
        recovery,
        ..
    } = founded;
    let day = "2026-12-22";
    let scoped = Person::new();
    let both = Grants::new(vec![
        Grant {
            right: Right::Enrol,
            scope: Scope::Project,
        },
        Grant {
            right: Right::Lock,
            scope: Scope::Project,
        },
    ])
    .expect("two rights");
    let scoped_id = held(
        &mut state,
        day,
        admission(
            &scoped,
            Appointed {
                external: false,
                grants: both,
            },
        ),
        &[&second, &owner],
    );
    let removed = Person::new();
    let removed_id = held(
        &mut state,
        day,
        admission(&removed, holding(Right::Diagnostics)),
        &[&second, &owner],
    );
    // The second owner removes, the first co-signing: the first added the
    // second on this day, so the second is no co-signer of the first's
    // acts on it.
    held(
        &mut state,
        day,
        Body::Removal {
            administrator: removed_id,
        },
        &[&second, &owner],
    );
    let version = held(
        &mut state,
        day,
        Body::Version {
            parent: None,
            tree: named("a tree"),
            message: "a version".to_owned(),
        },
        &[&second],
    );
    let approval = held(
        &mut state,
        day,
        Body::Approval {
            version,
            plan: named("a plan"),
        },
        &[&owner],
    );
    let used = state.rights().uses()[0].entry;
    Partition {
        state,
        owner,
        second,
        scoped,
        removed,
        stranger: Person::new(),
        recovery,
        owner_id,
        second_id,
        scoped_id,
        version,
        approval,
        used,
    }
}

/// An act of `kind` in the partition's project: the fields its kind
/// writes, about whom the partition has.
fn act_of(kind: Kind, partition: &Partition) -> Body {
    match kind {
        Kind::Version => Body::Version {
            parent: None,
            tree: named("another tree"),
            message: "another version".to_owned(),
        },
        Kind::Approval => Body::Approval {
            version: partition.version,
            plan: named("a plan"),
        },
        Kind::Publish => Body::Publish {
            version: partition.version,
            plan: named("a plan"),
            approvals: vec![partition.approval],
        },
        Kind::Admission => admission(&Person::new(), holding(Right::Diagnostics)),
        Kind::Renewal => Body::Renewal {
            administrator: partition.owner_id,
            key: Person::new().keyed,
        },
        Kind::Removal => Body::Removal {
            administrator: partition.second_id,
        },
        Kind::Grant => Body::Grant {
            administrator: partition.scoped_id,
            appointed: holding(Right::Diagnostics),
        },
        Kind::RecoveryKey => Body::RecoveryKey {
            key: Person::new().keyed.key,
            created: day("2026-11-24"),
        },
        Kind::RecoveryAcknowledgement => Body::RecoveryAcknowledgement {
            entry: partition.used,
            because: "a key lost".to_owned(),
        },
        other => fields(other),
    }
}

/// What a verdict says of its actor: refused as a stranger, as removed,
/// as holding no right to the kind, as the plane's, or past the actor.
fn of_the_actor(
    result: Result<atomos_project_ledger::verify::Accepted, atomos_project_ledger::verify::Refused>,
) -> &'static str {
    match result.map_err(|refused| refused.why) {
        Err(Error::Stranger { .. }) => "stranger",
        Err(Error::Removed { .. }) => "removed",
        Err(Error::Right { .. }) => "right",
        Err(Error::Plane { .. }) => "plane",
        _ => "passed",
    }
}

#[test]
fn every_kind_by_every_class_of_signer_is_judged_as_the_catalogue_says() {
    // Technique: partition testing, every kind of the catalogue by every
    // class of signer; oracle: decision 0349's table -- each kind's actor --
    // and decision 0097's consents for the kinds the catalogue alone
    // types, each alone and with a second owner.
    let partition = partition();
    let classes = [
        ("owner", &partition.owner),
        ("scoped", &partition.scoped),
        ("removed", &partition.removed),
        ("recovery", &partition.recovery),
        ("stranger", &partition.stranger),
    ];
    for kind in Kind::ALL {
        let word = kind.word();
        for (class, signer) in classes {
            // Who may act: an owner on every kind; `enrol` and `lock` on
            // the directory's, any administrator on an incident; the
            // recovery key on an admission and on its own replacement.
            let may = match class {
                "owner" => true,
                "scoped" => word.starts_with("directory.") || word.starts_with("incident."),
                "recovery" => matches!(word, "admin.admit" | "recovery.key"),
                _ => false,
            };
            let expected = match (class, word) {
                ("stranger", _) => "stranger",
                ("removed", _) => "removed",
                (_, "lock.raise") => "plane",
                _ if may => "passed",
                _ => "right",
            };
            let mut state = partition.state.clone();
            let body = act_of(kind, &partition);
            assert_eq!(
                of_the_actor(state.accept(&signed(&entry_on(&state, TODAY, body), &[&signer.key]))),
                expected,
                "{word} by the {class}"
            );
        }
        if matches!(kind.signer(), atomos_project_ledger::kind::Signer::Plane)
            || !matches!(act_of(kind, &partition), Body::Fields { .. })
        {
            continue;
        }
        let four_eyes = matches!(
            word,
            "directory.admission"
                | "directory.revocation"
                | "directory.name"
                | "directory.network"
                | "incident.close"
                | "erase"
        );
        let mut state = partition.state.clone();
        let alone = state.accept(&signed(
            &entry_on(&state, TODAY, fields(kind)),
            &[&partition.owner.key],
        ));
        assert_eq!(
            matches!(alone, Err(ref refused) if matches!(refused.why, Error::Consent { .. })),
            four_eyes,
            "{word} by one owner alone"
        );
        let mut state = partition.state.clone();
        state
            .accept(&signed(
                &entry_on(&state, TODAY, fields(kind)),
                &[&partition.owner.key, &partition.second.key],
            ))
            .unwrap_or_else(|refused| {
                panic!("{word} by two owners: {}", atomos_error::said(&refused))
            });
    }
}
