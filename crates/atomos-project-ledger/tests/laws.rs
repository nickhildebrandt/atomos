// SPDX-License-Identifier: Apache-2.0

//! The ledger's laws over generated ledgers (decision 0349): appending
//! never changes an earlier entry's verdict; the rights at every position
//! are the reference fold of decision 0096's text; reordering independent
//! entries changes no verdict.

mod common;

use std::collections::BTreeMap;

use atomos_project_ledger::entry::{Appointed, Body, Seen};
use atomos_project_ledger::kind::Kind;
use atomos_project_ledger::verify::State;
use atomos_statement::{Digest, Field};
use atomos_vault::administrator::rights::{Grants, Right};
use proptest::prelude::{
    ProptestConfig, Strategy, prop, prop_assert, prop_assert_eq, prop_oneof, proptest,
};

use common::{Person, TODAY, admission, entry_on, founded, holding, owner, signed};

/// What a generated step asks: who, and whom, by their places among the
/// people.
#[derive(Debug, Clone, Copy)]
enum Step {
    /// `actor` and `cosigner` admit `person` to `right`.
    Admit {
        actor: usize,
        cosigner: usize,
        person: usize,
        right: usize,
    },
    /// `actor` and `cosigner` appoint `person` anew to `right`.
    Grant {
        actor: usize,
        cosigner: usize,
        person: usize,
        right: usize,
    },
    /// `actor` and `cosigner` remove `person`.
    Remove {
        actor: usize,
        cosigner: usize,
        person: usize,
    },
    /// `actor` records an incident's event.
    Record { actor: usize, event: u8 },
}

/// The people of a generated ledger: the first owner, the recovery key,
/// and four more.
const PEOPLE: usize = 6;

fn step() -> impl Strategy<Value = Step> {
    let place = || 0..PEOPLE;
    prop_oneof![
        (place(), place(), place(), 0..5_usize).prop_map(|(actor, cosigner, person, right)| {
            Step::Admit {
                actor,
                cosigner,
                person,
                right,
            }
        }),
        (place(), place(), place(), 0..5_usize).prop_map(|(actor, cosigner, person, right)| {
            Step::Grant {
                actor,
                cosigner,
                person,
                right,
            }
        }),
        (place(), place(), place()).prop_map(|(actor, cosigner, person)| Step::Remove {
            actor,
            cosigner,
            person
        }),
        (place(), prop::num::u8::ANY).prop_map(|(actor, event)| Step::Record { actor, event }),
    ]
}

/// The right at `place` in the catalogue, granted on the project.
fn appointed(place: usize) -> Appointed {
    let right = Right::ALL[place % Right::ALL.len()];
    if right == Right::Full {
        owner()
    } else {
        holding(right)
    }
}

/// A generated ledger: each step made into an entry at the head and
/// judged, refused ones left out as a writer leaves them out. The ledger's
/// entries, and each step's verdict.
struct Generated {
    ledger: Vec<Vec<u8>>,
    verdicts: Vec<bool>,
    state: State,
    people: Vec<Person>,
}

fn generated(steps: &[Step]) -> Generated {
    let founded = founded();
    let mut people: Vec<Person> = vec![founded.owner, founded.recovery];
    people.extend((2..PEOPLE).map(|_| Person::new()));
    let mut ids: BTreeMap<usize, Digest> = BTreeMap::from([(0, founded.owner_id)]);
    let mut state = founded.state;
    let mut ledger = founded.ledger;
    let mut verdicts = Vec::new();
    for step in steps {
        let (body, signers, admits) = match *step {
            Step::Admit {
                actor,
                cosigner,
                person,
                right,
            } => (
                admission(&people[person], appointed(right)),
                vec![actor, cosigner],
                Some(person),
            ),
            Step::Grant {
                actor,
                cosigner,
                person,
                right,
            } => match ids.get(&person) {
                Some(id) => (
                    Body::Grant {
                        administrator: *id,
                        appointed: appointed(right),
                    },
                    vec![actor, cosigner],
                    None,
                ),
                None => continue,
            },
            Step::Remove {
                actor,
                cosigner,
                person,
            } => match ids.get(&person) {
                Some(id) => (
                    Body::Removal { administrator: *id },
                    vec![actor, cosigner],
                    None,
                ),
                None => continue,
            },
            Step::Record { actor, event } => (
                Body::Fields {
                    kind: Kind::IncidentRecord,
                    fields: vec![Field::new("event", &event.to_string()).expect("a field")],
                },
                vec![actor],
                None,
            ),
        };
        // Each person signs once: an actor who is also the co-signer is one.
        let mut places: Vec<usize> = Vec::new();
        for signer in signers {
            if !places.contains(&signer) {
                places.push(signer);
            }
        }
        let keys: Vec<&_> = places.iter().map(|&place| &people[place].key).collect();
        let bytes = signed(&entry_on(&state, TODAY, body), &keys);
        let accepted = state.accept(&bytes);
        verdicts.push(accepted.is_ok());
        if let Ok(accepted) = accepted {
            if let Some(person) = admits {
                ids.insert(person, accepted.digest);
            }
            ledger.push(bytes);
        }
    }
    Generated {
        ledger,
        verdicts,
        state,
        people,
    }
}

/// The administrators and their grants as decision 0096's text folds
/// them: an admission adds the administrator with what it grants, an
/// appointment anew replaces what they hold, a removal takes them out --
/// read from the accepted entries alone, with no rule of verification.
fn reference(ledger: &[Vec<u8>]) -> Vec<BTreeMap<Digest, Grants>> {
    let mut folds = vec![BTreeMap::new()];
    let mut held: BTreeMap<Digest, Grants> = BTreeMap::new();
    for bytes in ledger {
        let signed = atomos_statement::read(bytes).expect("a statement");
        let entry =
            atomos_project_ledger::entry::Entry::read(signed.statement()).expect("an entry");
        match entry.body {
            Body::Admission { appointed, .. } => {
                held.insert(signed.statement().digest(), appointed.grants);
            }
            Body::Grant {
                administrator,
                appointed,
            } => {
                held.insert(administrator, appointed.grants);
            }
            Body::Removal { administrator } => {
                held.remove(&administrator);
            }
            _ => {}
        }
        folds.push(held.clone());
    }
    folds
}

proptest! {
    // 48 cases, fewer than the tier's: each signs and verifies a ledger of up
    // to sixteen entries with Ed25519 keys made for it, and folds it again.
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn appending_never_changes_an_earlier_entry_s_verdict(steps in prop::collection::vec(step(), 0..16)) {
        // Technique: property-based; oracle: decision 0349 -- an entry is
        // judged by the entries before it alone, so every prefix of a
        // ledger verifies and the verdicts of a ledger's first steps are
        // those of the same steps alone.
        let whole = generated(&steps);
        let mut state = State::new();
        for bytes in &whole.ledger {
            state.accept(bytes).expect("every entry of the ledger holds where it stands");
            let prefix = atomos_project_ledger::verify::verify(
                whole.ledger.iter().take(usize::try_from(state.position()).expect("small")).map(Vec::as_slice),
            );
            prop_assert!(prefix.is_ok());
        }
        prop_assert_eq!(state.root(), whole.state.root());
        for cut in 0..=steps.len() {
            let part = generated(&steps[..cut]);
            prop_assert_eq!(&part.verdicts[..], &whole.verdicts[..part.verdicts.len()]);
        }
    }

    #[test]
    fn the_rights_at_every_position_are_the_reference_fold_of_decision_0096(
        steps in prop::collection::vec(step(), 0..16),
    ) {
        // Technique: property-based against a reference implementation;
        // oracle: decision 0096's text folded by `reference`.
        let whole = generated(&steps);
        let folds = reference(&whole.ledger);
        let mut state = State::new();
        for (position, bytes) in whole.ledger.iter().enumerate() {
            let held: BTreeMap<Digest, Grants> = state
                .rights()
                .administrators()
                .map(|administrator| (administrator.id, administrator.appointed.grants.clone()))
                .collect();
            prop_assert_eq!(&held, &folds[position], "at {}", position);
            state.accept(bytes).expect("it holds");
        }
        let held: BTreeMap<Digest, Grants> = state
            .rights()
            .administrators()
            .map(|administrator| (administrator.id, administrator.appointed.grants.clone()))
            .collect();
        prop_assert_eq!(&held, &folds[whole.ledger.len()]);
    }

    #[test]
    fn reordering_independent_entries_changes_no_verdict(
        steps in prop::collection::vec(step(), 0..10),
        first in 0..=u8::MAX,
        second in 0..=u8::MAX,
    ) {
        // Technique: metamorphic (a permutation); oracle: decision 0349 --
        // two entries that name each other in nothing and were both made
        // after the same checkpoint hold in either order, and leave the
        // same rights.
        let whole = generated(&steps);
        // Someone still admitted signs both: the first owner, or whoever
        // the generated acts left.
        let signer = whole
            .people
            .iter()
            .find(|person| whole.state.rights().holder(&person.keyed.key).is_some());
        let Some(signer) = signer else {
            return Ok(());
        };
        let event = |what: u8| Body::Fields {
            kind: Kind::IncidentRecord,
            fields: vec![Field::new("event", &format!("independent {what}")).expect("a field")],
        };
        let made = |what: u8| {
            let mut entry = entry_on(&whole.state, TODAY, event(what));
            entry.after = Seen::empty();
            signed(&entry, &[&signer.key])
        };
        let (one, other) = (made(first), made(second.wrapping_add(u8::from(first == second))));
        let mut forwards = whole.state.clone();
        let mut backwards = whole.state.clone();
        let ahead = (forwards.accept(&one).is_ok(), forwards.accept(&other).is_ok());
        let behind = (backwards.accept(&other).is_ok(), backwards.accept(&one).is_ok());
        prop_assert_eq!(ahead, (true, true));
        prop_assert_eq!(behind, (true, true));
        let holders = |state: &State| {
            state
                .rights()
                .administrators()
                .map(|administrator| (administrator.id, administrator.appointed.grants.clone()))
                .collect::<Vec<_>>()
        };
        prop_assert_eq!(holders(&forwards), holders(&backwards));
    }

    #[test]
    fn reordering_independent_admissions_changes_no_verdict_and_no_right(
        steps in prop::collection::vec(step(), 0..10),
        rights in (0..2_usize, 0..2_usize),
    ) {
        // Technique: metamorphic (a permutation of acts on the rights);
        // oracle: decision 0349 -- two admissions of two people, made
        // after the same checkpoint, hold in either order and fold to the
        // same administrators with the same rights.
        let whole = generated(&steps);
        // An owner still admitted acts, the recovery key -- people[1],
        // which no generated act replaces -- co-signing.
        let actor = whole.people.iter().find(|person| {
            whole
                .state
                .rights()
                .holder(&person.keyed.key)
                .is_some_and(|administrator| administrator.appointed.grants.is_full())
        });
        let Some(actor) = actor else {
            return Ok(());
        };
        let recovery = &whole.people[1];
        let rightful = [Right::Diagnostics, Right::Lock];
        let made = |person: &Person, right: Right| {
            let mut entry = entry_on(&whole.state, TODAY, admission(person, holding(right)));
            entry.after = Seen::empty();
            signed(&entry, &[&actor.key, &recovery.key])
        };
        let (one, other) = (
            made(&Person::new(), rightful[rights.0]),
            made(&Person::new(), rightful[rights.1]),
        );
        let mut forwards = whole.state.clone();
        let mut backwards = whole.state.clone();
        let ahead = (forwards.accept(&one).is_ok(), forwards.accept(&other).is_ok());
        let behind = (backwards.accept(&other).is_ok(), backwards.accept(&one).is_ok());
        prop_assert_eq!(ahead, (true, true));
        prop_assert_eq!(behind, (true, true));
        let holders = |state: &State| {
            state
                .rights()
                .administrators()
                .map(|administrator| (administrator.id, administrator.appointed.grants.clone()))
                .collect::<Vec<_>>()
        };
        prop_assert_eq!(holders(&forwards), holders(&backwards));
    }
}
