// SPDX-License-Identifier: Apache-2.0

//! Verification at a position (research `project-store.md` §6.3, decision
//! 0349 as amended on 2026-12-27): every entry judged where it stands, its
//! one signer, the actor, asked of the admission register at the head the
//! entry names (decision 0379) -- no act needs a second administrator's
//! approval, and none carries one (D-20261227-1912) -- and nothing after it
//! read to judge it.

mod common;

use atomos_project_ledger::entry::{Body, Seen};
use atomos_project_ledger::kind::Kind;
use atomos_project_ledger::verify::{Aside, Error, Judged, Refused, State, Waiting, verify};
use atomos_register::act::{Kind as Acting, Person};
use atomos_register::kept::Read;
use atomos_register::standing::Refusal;
use atomos_statement::Digest;
use atomos_vault::administrator::PrivateKey;
use atomos_vault::administrator::rights::{Grants, Right};

use common::{
    ANNA, BEN, CARLA, DORA, Office, Standings, TODAY, day, entry_on, fields, holding, key, named,
    signed, version,
};

/// What `result` refused, said whole where it was not refused.
fn refused<T: std::fmt::Debug>(result: Result<T, Refused>) -> Error {
    match result {
        Ok(accepted) => panic!("held: {accepted:?}"),
        Err(refused) => refused.why,
    }
}

/// Holds `error` to `expected`, saying it whole where it is not.
#[track_caller]
fn expect(error: &Error, expected: bool) {
    assert!(expected, "{}", atomos_error::said(error));
}

/// The verdict on a version signed by `signer` on `on`, judged against
/// the register `office` at `size` acts, at the first position of a ledger
/// judged against that register: its actor.
fn version_by(office: &Office, size: u64, on: &str, signer: &PrivateKey) -> Result<Person, Error> {
    let mut state = State::new(office.read());
    let mut entry = entry_on(&state, on, version(None, "a version"));
    entry.register = office.head_at(size);
    state
        .accept(&signed(&entry, &[signer]))
        .map(|accepted| accepted.actor)
        .map_err(|refused| refused.why)
}

/// What decision 0379 says of a version's signer at a position.
enum Expect {
    /// It holds, signed by the person.
    By(Person),
    /// Refused: the key was removed by the register at the size.
    Retired(u64),
    /// Refused: its actor does not hold `full`.
    NoRight,
    /// Refused: the key is suspended.
    Suspended,
    /// Refused: the register never admitted the key.
    Stranger,
}

impl Expect {
    /// Whether `verdict` is the one expected.
    fn met_by(&self, verdict: &Result<Person, Error>) -> bool {
        match (self, verdict) {
            (Self::By(person), Ok(actor)) => actor == person,
            (Self::Retired(at), Err(Error::Retired { size, .. })) => size == at,
            (Self::NoRight, Err(Error::Actor { kind, .. })) => *kind == Kind::Version,
            (Self::Suspended, Err(Error::Register { why, .. })) => {
                matches!(why, Refusal::Suspended { .. })
            }
            (Self::Stranger, Err(Error::Register { why, .. })) => {
                matches!(why, Refusal::Stranger { .. })
            }
            _ => false,
        }
    }
}

/// The register's sizes after each change of [`changed`].
struct Sizes {
    staffed: u64,
    retired: u64,
    lowered: u64,
    suspended: u64,
    released: u64,
}

/// An office staffed on the 20th whose register then changes: on the 22nd
/// Dora's key is removed and Ben's lowered to `enrol`; on the 23rd Anna
/// suspends Ben, and on the 25th Anna and the recovery key release him.
fn changed() -> (Office, Sizes) {
    let mut office = Office::staffed("2026-12-20");
    let staffed = office.size();
    let (anna, ben, dora, recovery) = (
        office.anna.clone(),
        office.ben.clone(),
        office.dora.clone(),
        office.recovery.clone(),
    );
    office.bare(Acting::Removal, &dora, &[&anna, &ben], "2026-12-22");
    let retired = office.size();
    office.scope(
        &ben,
        holding(Right::Enrol),
        &[&anna, &recovery],
        "2026-12-22",
    );
    let lowered = office.size();
    office.bare(Acting::Suspend, &ben, &[&anna], "2026-12-23");
    let suspended = office.size();
    office.bare(Acting::Release, &ben, &[&anna, &recovery], "2026-12-25");
    let released = office.size();
    let sizes = Sizes {
        staffed,
        retired,
        lowered,
        suspended,
        released,
    };
    (office, sizes)
}

#[test]
fn rights_at_position_a_signer_s_standing_is_the_register_s_at_the_head_its_entry_names() {
    // Breaker of `store:rights-at-position` (research `project-store.md`
    // §11). Technique: decision table of a signer's standing by the
    // register's position -- admitted, retired, rights lowered, never
    // admitted, suspended and released -- and the entry's day; oracle:
    // decision 0379 items 1, 3 and 4 -- whether a key signs is the
    // register's, an act counts once it is logged, a suspended key signs
    // nothing, a removed key nothing more -- read at the head the entry
    // names and at the acts its day cannot have missed, those logged two
    // days or more before it (decision 0349 as amended on 2026-12-27).
    type E = Expect;
    let (office, sizes) = changed();
    let Sizes {
        staffed,
        retired,
        lowered,
        suspended,
        released,
    } = sizes;
    let (anna, ben, carla, dora) = (&office.anna, &office.ben, &office.carla, &office.dora);
    let stranger = &key();
    // Each row: who signs, the register's size the entry names, its day in
    // December 2026, and the verdict 0379 gives.
    let table: [(&str, &PrivateKey, u64, &str, Expect); 14] = [
        ("admitted", anna, staffed, "21", E::By(ANNA)),
        (
            "admitted, the newest head",
            anna,
            released,
            "26",
            E::By(ANNA),
        ),
        ("before retirement", dora, staffed, "21", E::By(DORA)),
        (
            "before retirement, on its day",
            dora,
            staffed,
            "22",
            E::By(DORA),
        ),
        ("retired", dora, retired, "22", E::Retired(retired)),
        (
            "retired, an older head the day after",
            dora,
            staffed,
            "23",
            E::By(DORA),
        ),
        (
            "retired, an older head two days after",
            dora,
            staffed,
            "24",
            E::Retired(lowered),
        ),
        ("before lowering", ben, retired, "22", E::By(BEN)),
        ("lowered", ben, lowered, "22", E::NoRight),
        (
            "lowered, an older head two days after",
            ben,
            staffed,
            "24",
            E::NoRight,
        ),
        ("suspended", ben, suspended, "23", E::Suspended),
        ("released, still lowered", ben, released, "26", E::NoRight),
        ("never admitted", stranger, released, "26", E::Stranger),
        (
            "admitted, holding `enrol` alone",
            carla,
            staffed,
            "21",
            E::NoRight,
        ),
    ];
    for (row, signer, size, on, expect) in table {
        let verdict = version_by(&office, size, &format!("2026-12-{on}"), signer);
        assert!(expect.met_by(&verdict), "{row}: {verdict:?}");
    }
}

#[test]
fn an_administrator_without_full_still_records_an_incident() {
    // Technique: equivalence classes (a key lowered to `enrol`, a key
    // granted `enrol` alone); oracle: decision 0349 -- an incident's
    // record is any administrator's.
    let (office, _) = changed();
    for (signer, person) in [(&office.ben, BEN), (&office.carla, CARLA)] {
        let mut state = State::new(office.read());
        let entry = entry_on(&state, "2026-12-26", fields(Kind::IncidentRecord));
        let accepted = state.accept(&signed(&entry, &[signer])).expect("recorded");
        assert_eq!(accepted.actor, person);
    }
}

#[test]
fn a_later_change_of_rights_neither_voids_nor_forges_an_earlier_entry() {
    // Technique: state transition -- a ledger verified against the
    // register before a change and against the register after it; oracle:
    // decision 0349 as amended -- an entry is judged at the head it names,
    // so a removal logged later voids nothing it signed before, and a grant
    // logged later makes nothing hold that did not.
    let mut office = Office::staffed("2026-12-20");
    let (anna, ben, dora) = (office.anna.clone(), office.ben.clone(), office.dora.clone());
    let mut state = State::new(office.read());
    let first = signed(
        &entry_on(&state, "2026-12-21", version(None, "by Dora")),
        &[&dora],
    );
    state.accept(&first).expect("Dora signs while she may");
    let newcomer = key();
    let early = signed(
        &entry_on(&state, "2026-12-21", fields(Kind::IncidentOpen)),
        &[&newcomer],
    );
    assert!(matches!(
        refused(state.accept(&early)),
        Error::Register {
            why: Refusal::Stranger { .. },
            ..
        }
    ));
    office.bare(Acting::Removal, &dora, &[&anna, &ben], "2026-12-23");
    office.grant(
        &newcomer,
        atomos_register::act::Person([7; 16]),
        holding(Right::Enrol),
        &[&anna, &ben],
        "2026-12-23",
    );
    // Verified again against the register that holds both changes: Dora's
    // entry still holds, the newcomer's earlier one still does not.
    let state = verify([first.as_slice()], office.read()).expect("it holds");
    assert_eq!(state.position(), 1);
    let refused =
        verify([first.as_slice(), early.as_slice()], office.read()).expect_err("the newcomer's");
    assert_eq!(refused.position, 1);
    assert!(
        matches!(refused.why, Error::Register { .. }),
        "{}",
        atomos_error::said(&refused)
    );
}

#[test]
fn the_register_head_an_entry_names_is_this_register_s_and_never_goes_back() {
    // Technique: boundary values of `register` -- beyond the register held,
    // and so signed by nobody it can judge, another root at a size it
    // holds, older than the head named before; oracle: decision 0349 as
    // amended -- an entry is judged against a prefix of the project's
    // register, which never goes back: one naming an older head than an
    // entry before it is judged at that newer head as well (the
    // coordinator's ruling of 2026-12-29, so that a writer that held a
    // register put back is not refused for it) -- and a register's lag is
    // no verdict on an entry whose signatures do not verify (decision 0379
    // item 8).
    let mut office = Office::staffed("2026-12-20");
    let anna = office.anna.clone();
    let mut state = State::new(office.read());
    let mut entry = entry_on(&state, TODAY, fields(Kind::IncidentOpen));
    entry.register = Seen {
        size: office.size() + 1,
        root: office.head().root,
    };
    assert!(matches!(
        refused(state.accept(&signed(&entry, &[&anna]))),
        Error::RegisterAhead { size, held } if size == office.size() + 1 && held == office.size()
    ));
    // Signed twice, it is refused as no act's form before it is a register's
    // lag (D-20261227-1912).
    let twice = signed(&entry, &[&anna, &office.ben]);
    let error = refused(state.accept(&twice));
    expect(&error, matches!(error, Error::Signatures { signatures: 2 }));
    // Its bytes changed after it was signed, it is a forgery before it is a
    // register's lag: no head an entry names spares its signatures their
    // check, so a forged entry is refused, never left without a verdict.
    let forged = String::from_utf8(signed(&entry, &[&anna]))
        .expect("text")
        .replacen("what the row will type", "what the row will tipe", 1);
    let error = refused(state.accept(forged.as_bytes()));
    expect(&error, matches!(error, Error::Signature(_)));
    entry.register = Seen {
        size: 2,
        root: office.head().root,
    };
    assert!(matches!(
        refused(state.accept(&signed(&entry, &[&anna]))),
        Error::RegisterFork { size: 2 }
    ));
    entry.register = office.head_at(3);
    state
        .accept(&signed(&entry, &[&anna]))
        .expect("at three acts");
    assert_eq!(state.named(), 3);
    let mut entry = entry_on(&state, TODAY, fields(Kind::IncidentRecord));
    entry.register = office.head_at(2);
    state
        .accept(&signed(&entry, &[&anna]))
        .expect("an older head, Anna allowed at the newer one too");
    assert_eq!(state.named(), 3);
    entry.register = office.head_at(3);
    state
        .accept(&signed(&entry, &[&anna]))
        .expect("the same head again");
    assert_eq!(state.register().checkpoint.size, office.size());
    // Dora removed today, after an entry named that head: her entry naming
    // the head before her removal is judged at the newer one as well.
    let (ben, dora) = (office.ben.clone(), office.dora.clone());
    office.bare(Acting::Removal, &dora, &[&anna, &ben], TODAY);
    let mut state = State::new(office.read());
    let newest = entry_on(&state, TODAY, fields(Kind::IncidentOpen));
    state
        .accept(&signed(&newest, &[&anna]))
        .expect("at the newest head");
    let mut older = entry_on(&state, TODAY, fields(Kind::IncidentRecord));
    older.register = office.head_at(office.size() - 1);
    let error = refused(state.accept(&signed(&older, &[&dora])));
    expect(&error, matches!(error, Error::Retired { .. }));
}

#[test]
fn a_key_signs_until_the_day_before_it_expires() {
    // Technique: boundary values of the key's last day; oracle: Q-389 --
    // a key "signs until the day before" the day it expires on.
    let mut office = Office::founded("2026-12-20");
    let (anna, recovery, ben) = (
        office.anna.clone(),
        office.recovery.clone(),
        office.ben.clone(),
    );
    office.grant_until(
        &ben,
        BEN,
        atomos_vault::administrator::rights::Grants::full(),
        &[&recovery],
        ("2026-12-20", "2026-12-24"),
    );
    let size = office.size();
    assert!(version_by(&office, size, "2026-12-23", &ben).is_ok());
    let error = version_by(&office, size, "2026-12-24", &ben).expect_err("expired");
    expect(
        &error,
        matches!(error, Error::Expired { expires, day: on, .. } if expires == day("2026-12-24") && on == day("2026-12-24")),
    );
    assert!(version_by(&office, size, "2026-12-24", &anna).is_ok());
}

#[test]
fn the_recovery_key_signs_no_act_of_the_ledger_and_the_plane_none_yet() {
    // Technique: decision table of actors; oracle: decision 0349 -- the
    // ledger records what administrators decided: its actor is a person on
    // the register -- and D-20261227-1912: the recovery key is access, never
    // a consent, so it is no actor and co-signs nothing; the lock list's
    // raise is the Management Server's, of which the ledger holds no key
    // yet (roadmap M9.40).
    let office = Office::staffed("2026-12-20");
    let (anna, recovery) = (office.anna.clone(), office.recovery.clone());
    let mut state = State::new(office.read());
    for kind in [Kind::VaultWrite, Kind::IncidentOpen] {
        let entry = entry_on(&state, TODAY, fields(kind));
        let error = refused(state.accept(&signed(&entry, &[&recovery])));
        expect(
            &error,
            matches!(error, Error::Actor { kind: found, .. } if found == kind),
        );
    }
    let entry = entry_on(&state, TODAY, fields(Kind::LockRaise));
    let error = refused(state.accept(&signed(&entry, &[&anna])));
    expect(
        &error,
        matches!(
            error,
            Error::Plane {
                kind: Kind::LockRaise
            }
        ),
    );
    let entry = entry_on(&state, TODAY, fields(Kind::Erase));
    let error = refused(state.accept(&signed(&entry, &[&anna, &recovery])));
    expect(&error, matches!(error, Error::Signatures { signatures: 2 }));
    let accepted = state.accept(&signed(&entry, &[&anna])).expect("Anna alone");
    assert_eq!(accepted.actor, ANNA);
}

#[test]
fn every_act_is_its_actor_s_alone_by_the_right_its_kind_asks() {
    // Technique: decision table over who signs each kind -- one person or
    // several, holding the kind's right or not, the lone administrator or
    // one of several, a person granted on the entry's day; oracle:
    // D-20261227-1912, the owner's -- whoever holds the right an act asks does it
    // alone, an act carries its actor's signature and no other
    // administrator's, and there is no mode "with several administrators";
    // decision 0083 as D-20261227-1912 amends it -- one owner closes an incident.
    let lone = Office::founded("2026-12-20");
    let mut state = State::new(lone.read());
    let entry = entry_on(&state, TODAY, fields(Kind::Erase));
    let accepted = state
        .accept(&signed(&entry, &[&lone.anna]))
        .expect("the lone administrator");
    assert_eq!(accepted.actor, ANNA);
    let office = Office::staffed("2026-12-20");
    let (anna, ben, carla, dora) = (&office.anna, &office.ben, &office.carla, &office.dora);
    let verdict = |kind: Kind, on: &str, signers: &[&PrivateKey]| {
        let mut state = State::new(office.read());
        let entry = entry_on(&state, on, fields(kind));
        state
            .accept(&signed(&entry, signers))
            .map(|accepted| accepted.actor)
            .map_err(|refused| refused.why)
    };
    let two = |verdict: Result<Person, Error>| {
        matches!(verdict, Err(Error::Signatures { signatures: 2 }))
    };
    let no_right = |verdict: Result<Person, Error>, kind: Kind| matches!(verdict, Err(Error::Actor { kind: found, .. }) if found == kind);
    // Each row: the kind, its signers, and the actor it holds by -- none
    // where it is refused.
    for kind in [Kind::Erase, Kind::VaultWrite, Kind::IncidentClose] {
        assert_eq!(
            verdict(kind, TODAY, &[anna]).ok(),
            Some(ANNA),
            "{kind}: one of several"
        );
        assert!(
            two(verdict(kind, TODAY, &[anna, ben])),
            "{kind}: two owners"
        );
        assert!(
            no_right(verdict(kind, TODAY, &[carla]), kind),
            "{kind}: Carla holds no `full`"
        );
    }
    for kind in [Kind::IncidentOpen, Kind::IncidentRecord] {
        assert_eq!(verdict(kind, TODAY, &[carla]).ok(), Some(CARLA), "{kind}");
        assert!(two(verdict(kind, TODAY, &[carla, anna])), "{kind}");
    }
    // Anna and Ben granted Dora a key on the 20th: she acts alone on that
    // day as on any other, no second person's being asked.
    for on in ["2026-12-20", "2026-12-21"] {
        assert_eq!(verdict(Kind::Erase, on, &[dora]).ok(), Some(DORA), "{on}");
    }
}

#[test]
fn an_actor_holds_by_the_key_it_signed_with() {
    // Technique: decision table over a person's keys; oracle: decision
    // 0379 item 3 -- the register counts a signer by the key that signed:
    // a key without the right holds none, though another key of its person
    // holds it.
    let mut office = Office::staffed("2026-12-20");
    let (anna, ben, recovery) = (
        office.anna.clone(),
        office.ben.clone(),
        office.recovery.clone(),
    );
    let (anna_again, ben_enrol) = (key(), key());
    office.grant(
        &anna_again,
        ANNA,
        Grants::full(),
        &[&anna, &ben],
        "2026-12-20",
    );
    office.grant(
        &ben_enrol,
        BEN,
        holding(Right::Enrol),
        &[&anna, &recovery],
        "2026-12-20",
    );
    let verdict = |signer: &PrivateKey| {
        let mut state = State::new(office.read());
        let entry = entry_on(&state, TODAY, fields(Kind::Erase));
        state
            .accept(&signed(&entry, &[signer]))
            .map(|accepted| (accepted.actor, accepted.key))
            .map_err(|refused| refused.why)
    };
    assert_eq!(
        verdict(&anna_again).expect("Anna's second key"),
        (ANNA, common::public(&anna_again))
    );
    let error = verdict(&ben_enrol).expect_err("Ben's key holds `enrol`");
    expect(
        &error,
        matches!(
            error,
            Error::Actor {
                kind: Kind::Erase,
                ..
            }
        ),
    );
    assert_eq!(verdict(&ben).expect("Ben's own").0, BEN);
}

#[test]
fn an_act_logged_the_day_before_an_entry_s_day_never_voids_it() {
    // Technique: boundary value of the day rule; oracle: decision 0349 as
    // amended on 2026-12-27 -- an entry is dated up to tomorrow where it is
    // written, so an act logged the day before its day never reaches back
    // to void it, and one logged two days before binds it whatever older
    // head it names.
    let mut office = Office::staffed("2026-12-20");
    let staffed = office.size();
    let (anna, ben, dora) = (office.anna.clone(), office.ben.clone(), office.dora.clone());
    let mut state = State::new(office.read());
    let tomorrow = signed(
        &entry_on(&state, "2026-12-24", fields(Kind::IncidentOpen)),
        &[&dora],
    );
    state.accept(&tomorrow).expect("Dora's, dated tomorrow");
    office.bare(Acting::Removal, &dora, &[&anna, &ben], "2026-12-23");
    let mut state = verify([tomorrow.as_slice()], office.read()).expect("it still holds");
    let mut late = entry_on(&state, "2026-12-25", fields(Kind::IncidentRecord));
    late.register = office.head_at(staffed);
    let error = refused(state.accept(&signed(&late, &[&dora])));
    expect(
        &error,
        matches!(error, Error::Retired { size, .. } if size == office.size()),
    );
}

#[test]
fn an_act_a_slow_clock_logged_later_never_reaches_back_to_void_an_entry() {
    // Technique: error guessing -- a writer's clock that ran slow logs an
    // act after the removal with an earlier day; oracle: decision 0349 as
    // amended on 2026-12-27 -- an act logged later that day never reaches
    // back to void an entry, so the acts its day cannot have missed end at
    // the first one logged on that day or after.
    let mut office = Office::staffed("2026-12-20");
    let (anna, ben, carla, dora) = (
        office.anna.clone(),
        office.ben.clone(),
        office.carla.clone(),
        office.dora.clone(),
    );
    let mut state = State::new(office.read());
    let tomorrow = signed(
        &entry_on(&state, "2026-12-24", fields(Kind::IncidentOpen)),
        &[&dora],
    );
    state.accept(&tomorrow).expect("Dora's, dated tomorrow");
    office.bare(Acting::Removal, &dora, &[&anna, &ben], "2026-12-23");
    office.bare(Acting::Suspend, &carla, &[&anna], "2026-12-22");
    let state = verify([tomorrow.as_slice()], office.read()).expect("it still holds");
    assert_eq!(state.position(), 1);
}

#[test]
fn a_refusal_names_the_right_the_kind_asks() {
    // Technique: equivalence partitioning over what a kind asks -- `full`,
    // another right, any administrator; oracle: decision 0096 (the right
    // each kind asks of its actor), as `Signer` carries it.
    let refusal = |needs| {
        Error::Actor {
            kind: Kind::Erase,
            size: 3,
            needs,
        }
        .to_string()
    };
    assert!(refusal(Some(Right::Full)).ends_with(": an owner, who holds `full`"));
    assert!(refusal(Some(Right::Lock)).ends_with(": an administrator who holds `lock`"));
    assert!(refusal(Some(Right::Enrol)).ends_with(": an administrator who holds `enrol`"));
    assert!(refusal(None).ends_with(": an administrator of the project"));
}

#[test]
fn a_version_is_published_by_one_owner_onto_the_last() {
    // Technique: state transition through versions and publications;
    // oracle: research `project-store.md` §6.4 and decision 0349 as
    // D-20261227-1912 amends it -- a publication is its publisher's alone, an owner's, of a
    // version the ledger holds, onto the version published last; a version
    // follows a version proposed.
    let office = Office::staffed("2026-12-20");
    let (anna, ben, carla) = (&office.anna, &office.ben, &office.carla);
    let mut state = State::new(office.read());
    let proposed = signed(
        &entry_on(&state, TODAY, version(None, "the first")),
        &[anna],
    );
    let proposal = state.accept(&proposed).expect("proposed").digest;
    let plan = named("a plan");
    let publish =
        |state: &State, version: Digest| entry_on(state, TODAY, Body::Publish { version, plan });
    let error = refused(state.accept(&signed(&publish(&state, proposal), &[anna, ben])));
    expect(&error, matches!(error, Error::Signatures { signatures: 2 }));
    let error = refused(state.accept(&signed(&publish(&state, proposal), &[carla])));
    expect(
        &error,
        matches!(
            error,
            Error::Actor {
                kind: Kind::Publish,
                needs: Some(Right::Full),
                ..
            }
        ),
    );
    assert!(error.to_string().ends_with(": an owner, who holds `full`"));
    let accepted = state
        .accept(&signed(&publish(&state, proposal), &[ben]))
        .expect("published by another owner than the version's author");
    assert_eq!(accepted.actor, BEN);
    assert_eq!(state.published(), Some(&proposal));
    // A second version that does not follow the one published.
    let unrelated = signed(&entry_on(&state, TODAY, version(None, "beside")), &[anna]);
    let beside = state.accept(&unrelated).expect("proposed").digest;
    let error = refused(state.accept(&signed(&publish(&state, beside), &[anna])));
    expect(&error, matches!(error, Error::Behind { .. }));
    let next = signed(
        &entry_on(&state, TODAY, version(Some(proposal), "the second")),
        &[anna],
    );
    let second = state.accept(&next).expect("after the first").digest;
    state
        .accept(&signed(&publish(&state, second), &[anna]))
        .expect("onto the first");
    for (body, what) in [
        (version(Some(named("no version")), "orphan"), "a version"),
        (
            Body::Publish {
                version: named("nobody's"),
                plan,
            },
            "a publication",
        ),
    ] {
        let error = refused(state.accept(&signed(&entry_on(&state, TODAY, body), &[anna])));
        expect(
            &error,
            matches!(
                error,
                Error::Unknown {
                    what: "the version",
                    ..
                }
            ),
        );
        assert_eq!(state.position(), 5, "{what}");
    }
}

/// Three entries Anna signed in order on one ledger: their bytes.
fn three(office: &Office) -> Vec<Vec<u8>> {
    let mut state = State::new(office.read());
    let mut ledger = Vec::new();
    for kind in [
        Kind::IncidentOpen,
        Kind::IncidentRecord,
        Kind::IncidentRecord,
    ] {
        let bytes = signed(&entry_on(&state, TODAY, fields(kind)), &[&office.anna]);
        state.accept(&bytes).expect("Anna's");
        ledger.push(bytes);
    }
    ledger
}

#[test]
fn a_cut_reordered_or_re_signed_chain_is_refused_where_it_departs() {
    // Technique: mutation of a valid ledger -- an entry cut out, two
    // swapped, one co-signed, one signed again by another; oracle: decision
    // 0349 -- every entry names the ledger's checkpoint its actor saw, a
    // prefix of the ledger at or below its position, and the tree is over
    // the entries' bytes, so a ledger departed from is refused at the first
    // entry after the change that names a checkpoint the change moved. Each
    // entry here names the whole ledger before it, as a writer's does; an
    // entry naming an older checkpoint binds only that prefix, and may
    // stand after entries it did not see.
    let office = Office::staffed("2026-12-20");
    let ledger = three(&office);
    let whole = verify(ledger.iter().map(Vec::as_slice), office.read()).expect("it holds");
    assert_eq!(whole.position(), 3);
    let judged =
        |ledger: &[&[u8]]| verify(ledger.iter().copied(), office.read()).expect_err("departed");
    let cut = judged(&[&ledger[0], &ledger[2]]);
    assert_eq!(cut.position, 1);
    assert!(
        matches!(cut.why, Error::Ahead { size: 2 }),
        "{}",
        atomos_error::said(&cut)
    );
    let swapped = judged(&[&ledger[1], &ledger[0], &ledger[2]]);
    assert_eq!(swapped.position, 0);
    assert!(
        matches!(swapped.why, Error::Ahead { size: 1 }),
        "{}",
        atomos_error::said(&swapped)
    );
    // Co-signed, an entry is refused where it stands (D-20261227-1912); signed
    // again by another administrator alone, it holds there, and the entry
    // after it no longer names this ledger.
    let mut cosigned = atomos_statement::read(&ledger[1]).expect("a statement");
    cosigned.sign(&office.ben).expect("signed again");
    let cosigned = judged(&[&ledger[0], &cosigned.bytes()]);
    assert_eq!(cosigned.position, 1);
    assert!(
        matches!(cosigned.why, Error::Signatures { signatures: 2 }),
        "{}",
        atomos_error::said(&cosigned)
    );
    let statement = atomos_statement::read(&ledger[1])
        .expect("a statement")
        .statement()
        .clone();
    let resigned = atomos_statement::Signed::made(statement, &office.ben)
        .expect("signed")
        .bytes();
    let state = verify([ledger[0].as_slice(), &resigned], office.read())
        .expect("Ben's alone holds where it stands");
    assert_eq!(state.position(), 2);
    let after = judged(&[&ledger[0], &resigned, &ledger[2]]);
    assert_eq!(after.position, 2);
    assert!(
        matches!(after.why, Error::Fork { size: 2 }),
        "{}",
        atomos_error::said(&after)
    );
    // The same entry appended twice is a replay, and an entry dated before
    // the one before it is refused.
    let mut state = State::new(office.read());
    state.accept(&ledger[0]).expect("the first");
    let again = refused(state.accept(&ledger[0]));
    assert!(
        matches!(again, Error::Replayed { first: 0 }),
        "{}",
        atomos_error::said(&again)
    );
    let earlier = signed(
        &entry_on(&state, "2026-12-23", fields(Kind::IncidentRecord)),
        &[&office.anna],
    );
    let error = refused(state.accept(&earlier));
    expect(
        &error,
        matches!(error, Error::Earlier { day: on, last } if on == day("2026-12-23") && last == day(TODAY)),
    );
    let mut forked = entry_on(&state, TODAY, fields(Kind::IncidentRecord));
    forked.after = Seen {
        size: 1,
        root: [0; 32],
    };
    let error = refused(state.accept(&signed(&forked, &[&office.anna])));
    expect(&error, matches!(error, Error::Fork { size: 1 }));
}

#[test]
fn an_entry_appended_again_at_a_later_position_is_a_replay() {
    // Technique: state transition (the same statement, signed by another
    // owner, at a later position); oracle: decision 0349 -- an act is
    // appended once, by its statement's digest.
    let office = Office::staffed("2026-12-20");
    let mut state = State::new(office.read());
    let entry = entry_on(&state, TODAY, fields(Kind::Erase));
    state
        .accept(&signed(&entry, &[&office.anna]))
        .expect("Anna's");
    let error = refused(state.accept(&signed(&entry, &[&office.ben])));
    expect(&error, matches!(error, Error::Replayed { first: 0 }));
}

#[test]
fn an_entry_whose_bytes_are_not_its_one_way_of_writing_is_refused() {
    // Technique: equivalence classes of a form departed from; oracle:
    // decision 0349 -- a statement is written in one way, and an entry of
    // another ledger or kind is none of this one.
    let office = Office::staffed("2026-12-20");
    let anna = &office.anna;
    let mut state = State::new(office.read());
    let entry = entry_on(&state, TODAY, fields(Kind::IncidentOpen));
    let bytes = signed(&entry, &[anna]);
    let error = refused(state.accept(b"no statement\n"));
    expect(&error, matches!(error, Error::Form(_)));
    let armour = String::from_utf8(bytes.clone()).expect("text");
    let wrapped = armour.replacen(
        "-----BEGIN SSH SIGNATURE-----\n",
        "-----BEGIN SSH SIGNATURE-----\n\n",
        1,
    );
    let error = refused(state.accept(wrapped.as_bytes()));
    expect(
        &error,
        matches!(error, Error::Form(atomos_statement::Error::Written)),
    );
    let other = atomos_statement::Statement::new(
        atomos_statement::Namespace::new("atomos-other", "act").expect("a namespace"),
        Vec::new(),
    );
    let other = atomos_statement::Signed::made(other, anna)
        .expect("signed")
        .bytes();
    let error = refused(state.accept(&other));
    expect(&error, matches!(error, Error::Entry(_)));
    let changed = armour.replacen("what the row will type", "what the row will tipe", 1);
    let error = refused(state.accept(changed.as_bytes()));
    expect(&error, matches!(error, Error::Signature(_)));
    state.accept(&bytes).expect("as it was signed");
    assert_eq!(state.named(), office.size());
}

#[test]
fn verify_judges_every_entry_in_order_and_names_the_first_refused() {
    // Technique: state transition over a whole ledger; oracle: §6.3 --
    // "verification is a pure function of the ledger" and of the register.
    let office = Office::staffed("2026-12-20");
    let ledger = three(&office);
    let refused = verify(
        [ledger[0].as_slice(), &ledger[1], &ledger[1]],
        office.read(),
    )
    .expect_err("the replay");
    assert_eq!(refused.position, 2);
    assert!(
        atomos_error::said(&refused).starts_with("entry 2 does not hold"),
        "{}",
        atomos_error::said(&refused)
    );
    let state = verify(std::iter::empty(), office.read()).expect("the empty ledger");
    assert_eq!((state.position(), state.seen()), (0, Seen::empty()));
    assert_eq!(state.published(), None);
}

#[test]
fn an_entry_openssh_signed_over_the_canonical_bytes_is_judged_by_its_signer() {
    // Technique: differential, against another implementation; oracle:
    // OpenSSH's `ssh-keygen -Y sign` (PROTOCOL.sshsig), which decision
    // 0060 holds an administrator's signature to. The fixture is an
    // incident opened, its statement written by hand in the form of
    // decision 0349 as amended and signed by OpenSSH 10.0 with a key made
    // for it and deleted after:
    //
    //   ssh-keygen -t ed25519 -N "" -C "" -f key
    //   ssh-keygen -Y sign -n atomos-project/incident.open -f key statement
    //
    // then `signature ed25519` and the armour appended to the statement.
    // It names the empty register, which grants nobody: the signature
    // holds over the canonical bytes, and its key is the one the register
    // is asked about.
    let bytes = include_bytes!("fixtures/openssh/incident.entry");
    let signer = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKo1bely8FEJsLpVXSeHjWgkZgSlQehAY/3M5WV9FMHe";
    let signer = atomos_vault::administrator::PublicKey::read(signer).expect("its key");
    let read = atomos_statement::read(bytes).expect("a statement");
    assert_eq!(
        read.signers().expect("OpenSSH's signature holds"),
        std::slice::from_ref(&signer)
    );
    let mut state = State::new(atomos_register::kept::Read::empty("office"));
    let error = refused(state.accept(bytes));
    assert!(
        matches!(&error, Error::Register { size: 0, why: Refusal::Stranger { fingerprint } }
            if *fingerprint == signer.fingerprint()),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_signer_the_register_here_does_not_know_naming_a_later_head_is_not_judged() {
    // Breaker of the security finding 2 of 2026-12-29: an entry naming a
    // register size not held yet was said as a lag before its signer was
    // judged against the register held here, so a stranger's entry naming
    // u64::MAX acts stopped every verdict as a register behind. Technique:
    // decision table (signer known and allowed, admitted since, a
    // stranger; register here before and at the head named); oracle: the
    // coordinator's ruling of 2026-12-29 on decision 0349 -- the signer
    // first: one the register here knows and allows may wait for a lag;
    // any other is not judged, never counted as holding, and at the head
    // it names, once held, a signer still unknown is refused.
    let mut office = Office::staffed("2026-12-20");
    let before = office.read();
    let (anna, ben) = (office.anna.clone(), office.ben.clone());
    let (newcomer, stranger) = (key(), key());
    let beyond = |state: &State, size: u64| {
        let mut entry = entry_on(state, TODAY, fields(Kind::IncidentOpen));
        entry.register = Seen {
            size,
            root: office.head().root,
        };
        entry
    };
    let mut state = State::new(before.clone());
    let error = refused(state.accept(&signed(&beyond(&state, u64::MAX), &[&stranger])));
    expect(
        &error,
        matches!(error, Error::Unjudged { size: u64::MAX, held } if held == before.checkpoint.size),
    );
    assert!(
        atomos_error::said(&error).starts_with(&format!(
            "it is not judged: the register held here ends at {} acts, the entry names {}",
            before.checkpoint.size,
            u64::MAX
        )),
        "{}",
        atomos_error::said(&error)
    );
    // Anna, whom the register here knows and allows: a lag.
    let error = refused(state.accept(&signed(&beyond(&state, u64::MAX), &[&anna])));
    expect(&error, matches!(error, Error::RegisterAhead { .. }));
    assert_eq!(state.position(), 0);
    // The register grows by the newcomer's admission: judged against the
    // register before it, the newcomer's entry naming that head is not
    // judged; against the register that holds it, it holds, and the
    // stranger's is refused.
    office.grant(
        &newcomer,
        Person([9; 16]),
        holding(Right::Enrol),
        &[&anna, &ben],
        "2026-12-21",
    );
    let mut entry = entry_on(&state, TODAY, fields(Kind::IncidentOpen));
    entry.register = office.head();
    let error = refused(state.accept(&signed(&entry, &[&newcomer])));
    expect(&error, matches!(error, Error::Unjudged { .. }));
    let mut caught_up = State::new(office.read());
    let error = refused(caught_up.accept(&signed(&entry, &[&stranger])));
    expect(
        &error,
        matches!(
            error,
            Error::Register {
                why: Refusal::Stranger { .. },
                ..
            }
        ),
    );
    let accepted = caught_up
        .accept(&signed(&entry, &[&newcomer]))
        .expect("admitted at the head it names");
    assert_eq!(accepted.actor, Person([9; 16]));
}

/// `body` signed by `signer`, dated `on`, at the first position of a
/// ledger, naming the register `office` at `size` acts.
fn naming(office: &Office, size: u64, on: &str, body: Body, signer: &PrivateKey) -> Vec<u8> {
    let entry = atomos_project_ledger::entry::Entry {
        day: day(on),
        after: Seen::empty(),
        register: office.head_at(size),
        body,
    };
    signed(&entry, &[signer])
}

/// The verdicts on `bytes` at the first position of a ledger judged against
/// `register` today here: `accept`'s, and `judge`'s.
fn verdicts(register: &Read, bytes: &[u8]) -> (Result<Person, Refused>, Result<Judged, Refused>) {
    let accepted = State::on(register.clone(), day(TODAY))
        .accept(bytes)
        .map(|accepted| accepted.actor);
    let judged = State::on(register.clone(), day(TODAY)).judge(bytes);
    (accepted, judged)
}

/// That `bytes` is refused at once by `accept` and `judge` alike against
/// `register`, saying `said` whole.
#[track_caller]
fn refused_at_once(register: &Read, bytes: &[u8], said: &str) {
    let (accepted, judged) = verdicts(register, bytes);
    let accepted = accepted.expect_err("refused by accept");
    assert_eq!(atomos_error::said(&accepted), said);
    let judged = judged.expect_err("refused by judge, never set aside");
    assert_eq!(atomos_error::said(&judged), said);
}

/// That `bytes` waits against `register` as `waiting` -- `accept` refusing
/// it saying `said` whole, `judge` setting it aside, never counted.
#[track_caller]
fn waits(register: &Read, bytes: &[u8], waiting: Waiting, said: &str) {
    let (accepted, judged) = verdicts(register, bytes);
    let accepted = accepted.expect_err("refused by accept");
    assert_eq!(atomos_error::said(&accepted), said);
    match judged {
        Ok(Judged::Aside(aside)) => assert_eq!(aside.waiting, waiting),
        other => panic!("not set aside: {other:?}"),
    }
}

/// What a refusal for a day past tomorrow here says of an entry dated `on`
/// and signed by `signer`.
fn dated(on: &str, signer: &PrivateKey) -> String {
    format!(
        "entry 0 does not hold: it is dated {on}, more than a day after {TODAY}, today here, \
         signed by {}: the clock that dated it ran ahead of the clock here -- no writer dates an \
         entry past its tomorrow, and it is judged again on a later day",
        common::public(signer).fingerprint()
    )
}

#[test]
fn one_day_bounds_every_signer_s_entry_whatever_head_it_names() {
    // Breaker of foldtrainp-0r-8 and assurance-r17-3. Technique: boundary
    // values of the day (today, tomorrow, the day after) crossed with the
    // head named (held here, beyond); oracle: D-20261231-0250 and
    // D-20261231-1241 -- an entry dated more than a day after today here is
    // refused for its day, whoever signed it and whatever head it names; a
    // known signer allowed here waits for a lag within that day.
    let mut standings = Standings::new();
    let held = standings.size();
    standings.moved_on();
    let Standings {
        office, held: read, ..
    } = &standings;
    let anna = &office.anna;
    let named = office.size();
    for on in [TODAY, "2026-12-25"] {
        let bytes = naming(office, held, on, fields(Kind::IncidentOpen), anna);
        let (accepted, judged) = verdicts(read, &bytes);
        assert_eq!(accepted.ok(), Some(ANNA), "{on}");
        assert!(matches!(judged, Ok(Judged::Held(_))), "{on}");
        let bytes = naming(office, named, on, fields(Kind::IncidentOpen), anna);
        waits(
            read,
            &bytes,
            Waiting::Lag { named, held },
            &format!(
                "entry 0 does not hold: it was judged against the register at {named} acts, and \
                 the register here holds {held}: it is judged where the register holds that head"
            ),
        );
    }
    for size in [held, named] {
        let bytes = naming(office, size, "2026-12-26", fields(Kind::IncidentOpen), anna);
        refused_at_once(read, &bytes, &dated("2026-12-26", anna));
    }
    // Judged on a later day, on its own day it is judged as any other.
    let bytes = naming(office, held, "2026-12-26", fields(Kind::IncidentOpen), anna);
    let mut later = State::on(read.clone(), day("2026-12-25"));
    assert_eq!(later.accept(&bytes).expect("on a later day").actor, ANNA);
}

#[test]
fn a_removed_or_expired_signer_naming_a_head_beyond_is_refused_at_once() {
    // Breaker of foldtrainp-0r-6. Technique: equivalence classes of a
    // final standing (a key removed, the old key of a renewal, a key
    // expired on the entry's day, one suspended and expired); oracle:
    // D-20261231-0250 -- a removal and an expiry are final, so the entry is
    // refused at once with its own reason, from `accept` and `judge` alike,
    // never set aside as signed by a key unknown here; and a reader that
    // holds the head it names refuses it with the same reason.
    let mut standings = Standings::new();
    let held = standings.size();
    standings.moved_on();
    let Standings {
        office,
        held: read,
        eva,
        fay,
        gus,
    } = &standings;
    let named = office.size();
    let version = || common::version(None, "a version");
    for signer in [&office.dora, eva] {
        let fingerprint = common::public(signer).fingerprint();
        let bytes = naming(office, named, TODAY, version(), signer);
        refused_at_once(
            read,
            &bytes,
            &format!(
                "entry 0 does not hold: it is signed by {fingerprint}, a key the register at \
                 {held} acts had removed: rights are the register's where an entry stands"
            ),
        );
        refused_at_once(
            &office.read(),
            &bytes,
            &format!(
                "entry 0 does not hold: it is signed by {fingerprint}, a key the register at \
                 {named} acts had removed: rights are the register's where an entry stands"
            ),
        );
    }
    for signer in [fay, gus] {
        let bytes = naming(office, named, "2026-12-25", version(), signer);
        let said = format!(
            "entry 0 does not hold: the key {} expires on 2026-12-25 and signs nothing on \
             2026-12-25 (Q-389)",
            common::public(signer).fingerprint()
        );
        refused_at_once(read, &bytes, &said);
        // Gus still suspended there: the expiry is said before the
        // suspension wherever the entry is read.
        refused_at_once(&office.read(), &bytes, &said);
    }
}

#[test]
fn a_known_signer_without_the_right_at_the_head_held_waits_for_the_head_it_names() {
    // Breaker of foldtrainp-0r-6 as the coordinator narrowed it (03:17).
    // Technique: state transition (the register here at the held head, then
    // moved on to the head named by a scope act that grants the right, or
    // by one that does not); oracle: D-20261231-0250 -- a right is not
    // final, so the entry waits, in its own words, never unknown here, and
    // is judged at the head it names: held where the right was granted on
    // the way, refused there otherwise (a register that lags voids
    // nothing); at a head held here a missing right is refused at once.
    let build = |granted: bool| {
        let mut standings = Standings::new();
        let (anna, carla, recovery) = (
            standings.office.anna.clone(),
            standings.office.carla.clone(),
            standings.office.recovery.clone(),
        );
        if granted {
            standings
                .office
                .scope(&carla, Grants::full(), &[&anna, &recovery], "2026-12-23");
        } else {
            standings.moved_on();
        }
        standings
    };
    for granted in [true, false] {
        let standings = build(granted);
        let Standings {
            office, held: read, ..
        } = &standings;
        let (held, named) = (read.checkpoint.size, office.size());
        let carla = &office.carla;
        let version = || common::version(None, "Carla's version");
        let bytes = naming(office, named, "2026-12-25", version(), carla);
        waits(
            read,
            &bytes,
            Waiting::Unentitled { named, held },
            &format!(
                "entry 0 does not hold: it is not judged yet: its signer is known, but without \
                 the right at the head held here, {held} acts -- the entry names the register at \
                 {named} acts, and is judged there once the register here holds that head; it is \
                 dated no further than tomorrow"
            ),
        );
        let (caught_up, _) = verdicts(&office.read(), &bytes);
        if granted {
            assert_eq!(caught_up.expect("granted on the way"), CARLA);
        } else {
            assert_eq!(
                atomos_error::said(&caught_up.expect_err("never granted")),
                format!(
                    "entry 0 does not hold: its actor holds no right to sign version at the \
                     register's {named} acts: an owner, who holds `full`"
                )
            );
        }
        let ahead = naming(office, named, "2026-12-26", version(), carla);
        refused_at_once(read, &ahead, &dated("2026-12-26", carla));
        // At the head held here, a missing right is refused at once.
        let bytes = naming(office, held, TODAY, version(), carla);
        refused_at_once(
            read,
            &bytes,
            &format!(
                "entry 0 does not hold: its actor holds no right to sign version at the \
                 register's {held} acts: an owner, who holds `full`"
            ),
        );
        // The recovery key, the actor of nothing here, is not final either.
        let bytes = naming(office, named, TODAY, version(), &office.recovery);
        let (_, judged) = verdicts(read, &bytes);
        assert!(
            matches!(
                judged,
                Ok(Judged::Aside(Aside {
                    waiting: Waiting::Unentitled { .. },
                    ..
                }))
            ),
            "{judged:?}"
        );
    }
}

#[test]
fn a_known_signer_suspended_at_the_head_held_waits_for_the_head_it_names() {
    // Technique: state transition (Ben suspended at the head held here, the
    // register then moved on by a release act, or by one that changes
    // nothing of his); oracle: the coordinator's answer after 03:26 --
    // "known, but suspended at the head held here", waiting under the
    // one-day bound, as a release act may end a suspension; judged at the
    // head it names: held where he was released, refused there with the
    // suspension's own refusal otherwise.
    for released in [true, false] {
        let mut standings = Standings::new();
        if released {
            let (anna, ben, recovery) = (
                standings.office.anna.clone(),
                standings.office.ben.clone(),
                standings.office.recovery.clone(),
            );
            standings
                .office
                .bare(Acting::Release, &ben, &[&anna, &recovery], "2026-12-23");
        } else {
            standings.moved_on();
        }
        let Standings {
            office, held: read, ..
        } = &standings;
        let (held, named) = (read.checkpoint.size, office.size());
        let ben = &office.ben;
        let bytes = naming(office, named, TODAY, fields(Kind::Erase), ben);
        waits(
            read,
            &bytes,
            Waiting::Suspended { named, held },
            &format!(
                "entry 0 does not hold: it is not judged yet: its signer is known, but suspended \
                 at the head held here, {held} acts -- the entry names the register at {named} \
                 acts, and is judged there once the register here holds that head; it is dated \
                 no further than tomorrow"
            ),
        );
        let (caught_up, _) = verdicts(&office.read(), &bytes);
        if released {
            assert_eq!(caught_up.expect("released on the way"), BEN);
        } else {
            assert_eq!(
                atomos_error::said(&caught_up.expect_err("still suspended")),
                format!(
                    "entry 0 does not hold: the register at {named} acts refuses its actor: {} \
                     is suspended, and a suspended key signs nothing until it is released",
                    common::public(ben).fingerprint()
                )
            );
        }
        let ahead = naming(office, named, "2026-12-26", fields(Kind::Erase), ben);
        refused_at_once(read, &ahead, &dated("2026-12-26", ben));
    }
}

#[test]
fn a_key_the_register_here_does_not_hold_is_unknown_here_within_the_day() {
    // Technique: boundary value of the day for a stranger; oracle: the
    // coordinator's ruling of 2026-12-30 on decision 0349, as today -- not
    // judged, who signed it unknown here, within tomorrow; refused for its
    // day past it.
    let mut standings = Standings::new();
    let held = standings.size();
    standings.moved_on();
    let Standings {
        office, held: read, ..
    } = &standings;
    let named = office.size();
    let stranger = key();
    let bytes = naming(
        office,
        named,
        "2026-12-25",
        fields(Kind::IncidentOpen),
        &stranger,
    );
    waits(
        read,
        &bytes,
        Waiting::Unknown { named, held },
        &format!(
            "entry 0 does not hold: it is not judged: the register held here ends at {held} acts, \
             the entry names {named}, and its signer is a key the register here does not hold -- \
             it counts for nothing until the register's newest head is fetched, and is refused \
             there if its signer is still unknown"
        ),
    );
    let ahead = naming(
        office,
        named,
        "2026-12-26",
        fields(Kind::IncidentOpen),
        &stranger,
    );
    refused_at_once(read, &ahead, &dated("2026-12-26", &stranger));
}

#[test]
fn an_entry_s_own_faults_are_refused_before_it_waits_behind_one_set_aside() {
    // Breaker of foldtrainp-0r-9. Technique: state transition over a
    // ledger with one entry set aside -- a newcomer's version naming a head
    // beyond the one held here, dated tomorrow; oracle: `refused_once_held`'s
    // own rule -- an entry waits only for what it would be refused for once
    // the set-aside one holds -- and the ruling's "an entry that waits
    // stops nothing" (2026-12-29, option B): a fork of the register held at
    // a held head, and a signer without the right there, are refused
    // whatever the set-aside entry becomes, and so, at a head beyond, are
    // a signer removed there and a kind no administrator signs; an honest
    // entry that depends on it waits, and holds once it does.
    let mut office = Office::staffed("2026-12-20");
    let (anna, ben, carla, dora) = (
        office.anna.clone(),
        office.ben.clone(),
        office.carla.clone(),
        office.dora.clone(),
    );
    office.bare(Acting::Removal, &dora, &[&anna, &ben], "2026-12-20");
    let suspended = key();
    office.grant(
        &suspended,
        Person([8; 16]),
        Grants::full(),
        &[&anna, &ben],
        "2026-12-20",
    );
    office.bare(Acting::Suspend, &suspended, &[&anna], "2026-12-20");
    let before = office.read();
    let newcomer = key();
    office.grant(
        &newcomer,
        Person([9; 16]),
        Grants::full(),
        &[&anna, &ben],
        "2026-12-21",
    );
    let mut state = State::on(before.clone(), day(TODAY));
    let proposed = naming(
        &office,
        office.size(),
        "2026-12-25",
        version(None, "the newcomer's"),
        &newcomer,
    );
    let Judged::Aside(aside) = state.judge(&proposed).expect("set aside") else {
        panic!("held against the register before the newcomer");
    };
    let held = before.checkpoint.size;
    let at_held = |body: Body, signer: &PrivateKey, root: Option<[u8; 32]>| {
        let mut entry = entry_on(&state, TODAY, body);
        entry.register = Seen {
            size: held,
            root: root.unwrap_or(before.checkpoint.root),
        };
        signed(&entry, &[signer])
    };
    // (a) A fork of the register held, at a held head: refused at once.
    let forked = at_held(fields(Kind::IncidentOpen), &anna, Some([0; 32]));
    let error = refused(state.clone().judge(&forked));
    expect(
        &error,
        matches!(error, Error::RegisterFork { size } if size == held),
    );
    // (b) A signer without the right at the held head: refused at once.
    let unentitled = at_held(version(None, "Carla's"), &carla, None);
    let error = refused(state.clone().judge(&unentitled));
    expect(
        &error,
        matches!(error, Error::Actor { kind: Kind::Version, size, .. } if size == held),
    );
    // At a head beyond, dated before the one set aside: a removed signer,
    // and a kind no administrator signs, are refused at once.
    let beyond = |body: Body, signer: &PrivateKey| {
        let mut entry = entry_on(&state, TODAY, body);
        entry.register = office.head();
        signed(&entry, &[signer])
    };
    let error = refused(
        state
            .clone()
            .judge(&beyond(fields(Kind::IncidentOpen), &dora)),
    );
    expect(
        &error,
        matches!(error, Error::Retired { size, .. } if size == held),
    );
    // A kind no administrator signs is refused whoever signed it, at a head
    // beyond: an active signer, one suspended at the head held and a key
    // unknown here, which would otherwise wait for it; and at the head held,
    // where the suspended one would otherwise be refused as suspended
    // (review of the block, finding 1).
    let raised = [&anna, &suspended, &key()].map(|signer| beyond(fields(Kind::LockRaise), signer));
    let raised_here = at_held(fields(Kind::LockRaise), &suspended, None);
    refused_as_plane(&state, raised.iter().chain([&raised_here]));
    // Dated before the one set aside, an honest entry waits for it.
    let before_it = at_held(fields(Kind::IncidentOpen), &anna, None);
    let error = refused(state.clone().accept(&before_it));
    expect(&error, matches!(error, Error::Waits { on: 0, .. }));
    // (c) An honest later entry that depends on it waits for it.
    let mut after = entry_on(&state, "2026-12-25", version(Some(aside.digest), "Anna's"));
    after.register = before_head(&before);
    let after = signed(&after, &[&anna]);
    let waiting = state.judge(&after).expect("set aside");
    assert!(
        matches!(
            waiting,
            Judged::Aside(Aside {
                waiting: Waiting::On { entry: 0 },
                ..
            })
        ),
        "{waiting:?}"
    );
    // (d) The set-aside one held, the one after it holds too.
    let whole = verify([proposed.as_slice(), &after], office.read()).expect("both hold");
    assert_eq!(whole.position(), 2);
    assert_eq!(whole.aside(), []);
}

/// That `state` refuses each of `entries` at once, a kind no administrator
/// signs, whoever signed it.
fn refused_as_plane<'a>(state: &State, entries: impl IntoIterator<Item = &'a Vec<u8>>) {
    for entry in entries {
        let error = refused(state.clone().judge(entry));
        expect(
            &error,
            matches!(
                error,
                Error::Plane {
                    kind: Kind::LockRaise
                }
            ),
        );
    }
}

/// The head of the register `read`, as an entry names it.
fn before_head(read: &Read) -> Seen {
    Seen {
        size: read.checkpoint.size,
        root: read.checkpoint.root,
    }
}
