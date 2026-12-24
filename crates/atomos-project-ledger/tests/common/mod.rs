// SPDX-License-Identifier: Apache-2.0

//! What the crate's tests share: a project's people with their keys, and
//! the entries they sign, made as `atomos admin` and `atomos publish` will
//! make them.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use atomos_ledger::key::Composite;
use atomos_project_ledger::entry::{Appointed, Body, Entry, Keyed};
use atomos_project_ledger::kind::Kind;
use atomos_project_ledger::verify::{Accepted, Refused, State};
use atomos_secret::Key;
use atomos_statement::{Digest, Field, Signed};
use atomos_vault::administrator::rights::{Grant, Grants, Right, Scope};
use atomos_vault::administrator::{Day, PrivateKey};

/// The day every test signs on, unless it says otherwise.
pub(crate) const TODAY: &str = "2026-12-24";

/// The day the project was founded: before every other entry's, as an
/// entry is dated no earlier than the one before it.
pub(crate) const FOUNDED: &str = "2026-12-20";

/// The origin of the tests' ledgers.
pub(crate) const ORIGIN: &str = "atomos-project/office";

/// A day.
pub(crate) fn day(written: &str) -> Day {
    written.parse().expect("a day")
}

/// A replica's signer of checkpoints, from the seed `[seed; 32]`.
pub(crate) fn signer_of(seed: u8) -> Composite {
    Composite::new(ORIGIN, &Key::new(Box::new([seed; 32]))).expect("a composite key")
}

/// A digest that names something no entry is: a tree, a plan, a person.
pub(crate) fn named(what: &str) -> Digest {
    Digest::of("atomos test", what.as_bytes())
}

/// A person who signs: their key, and its days.
pub(crate) struct Person {
    pub(crate) key: PrivateKey,
    pub(crate) keyed: Keyed,
}

impl Person {
    /// A person whose key was made on `created`, good for a year.
    pub(crate) fn made(created: &str) -> Self {
        let key = PrivateKey::generate().expect("a key");
        let created = day(created);
        let keyed = Keyed {
            key: key.public().expect("its public half"),
            created,
            expires: created.years_later(1),
        };
        Self { key, keyed }
    }

    /// A person whose key was made a month before [`TODAY`].
    pub(crate) fn new() -> Self {
        Self::made("2026-11-24")
    }
}

/// `full`, alone.
pub(crate) fn owner() -> Appointed {
    Appointed {
        external: false,
        grants: Grants::full(),
    }
}

/// `right` on the whole project.
pub(crate) fn holding(right: Right) -> Appointed {
    Appointed {
        external: false,
        grants: Grants::new(vec![Grant {
            right,
            scope: Scope::Project,
        }])
        .expect("a grant"),
    }
}

/// An entry of `body` made on `day` after the state's head, its statement
/// unsigned.
pub(crate) fn entry_on(state: &State, day: &str, body: Body) -> Entry {
    Entry {
        day: self::day(day),
        after: state.seen(),
        body,
    }
}

/// `entry` signed by each of `signers`, in order: its bytes.
pub(crate) fn signed(entry: &Entry, signers: &[&PrivateKey]) -> Vec<u8> {
    let statement = entry.statement().expect("a statement");
    let (first, rest) = signers.split_first().expect("a signer");
    let mut signed = Signed::made(statement, first).expect("signed");
    for signer in rest {
        signed.cosign(signer).expect("co-signed");
    }
    signed.bytes()
}

/// `body` made today after the state's head, signed by `signers`, judged.
pub(crate) fn act(
    state: &mut State,
    body: Body,
    signers: &[&PrivateKey],
) -> Result<Accepted, Refused> {
    let entry = entry_on(state, TODAY, body);
    state.accept(&signed(&entry, signers))
}

/// An admission of `person` to `appointed`.
pub(crate) fn admission(person: &Person, appointed: Appointed) -> Body {
    Body::Admission {
        key: person.keyed.clone(),
        person: named("a person's encrypted record"),
        appointed,
    }
}

/// The fields of a kind another row types.
pub(crate) fn fields(kind: Kind) -> Body {
    Body::Fields {
        kind,
        fields: vec![Field::new("subject", "what the row will type").expect("a field")],
    }
}

/// A project begun by its first owner, its recovery key vouched for: the
/// state, its entries, the owner's id, the owner and the recovery key.
pub(crate) struct Founded {
    pub(crate) state: State,
    pub(crate) ledger: Vec<Vec<u8>>,
    pub(crate) owner: Person,
    pub(crate) owner_id: Digest,
    pub(crate) recovery: Person,
}

/// A project begun by its first owner, who vouches for its recovery key.
pub(crate) fn founded() -> Founded {
    let mut state = State::new();
    let owner = Person::new();
    let first = signed(
        &entry_on(&state, FOUNDED, admission(&owner, self::owner())),
        &[&owner.key],
    );
    let owner_id = state
        .accept(&first)
        .expect("the first owner admits themselves")
        .digest;
    let recovery = Person::new();
    let vouched = signed(
        &entry_on(
            &state,
            FOUNDED,
            Body::RecoveryKey {
                key: recovery.keyed.key.clone(),
                created: recovery.keyed.created,
            },
        ),
        &[&owner.key],
    );
    state
        .accept(&vouched)
        .expect("the owner vouches for the recovery key");
    Founded {
        state,
        ledger: vec![first, vouched],
        owner,
        owner_id,
        recovery,
    }
}

/// `person` admitted to `appointed` by `signers`: their id.
pub(crate) fn admitted(
    state: &mut State,
    person: &Person,
    appointed: Appointed,
    signers: &[&PrivateKey],
) -> Digest {
    act(state, admission(person, appointed), signers)
        .expect("admitted")
        .digest
}
