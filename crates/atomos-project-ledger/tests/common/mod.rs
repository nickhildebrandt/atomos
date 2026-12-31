// SPDX-License-Identifier: Apache-2.0

//! What the crate's tests share: a project's admission register written by
//! its writer as the register's own command line writes it (decision 0379),
//! the people whose keys it grants, and the ledger's entries they sign.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use atomos_brake::limits::Limits;
use atomos_ledger::key::Composite;
use atomos_project_ledger::entry::{Body, Entry, Seen};
use atomos_project_ledger::kind::Kind;
use atomos_project_ledger::verify::State;
use atomos_register::act::{Act, ActId, Body as Acted, Kind as Acting, Person};
use atomos_register::checkpoint::origin;
use atomos_register::identity::Subject;
use atomos_register::kept::{Kept, Read};
use atomos_secret::Key;
use atomos_statement::{Digest, Field, Signed};
use atomos_vault::administrator::rights::{Grant, Grants, Right, Scope};
use atomos_vault::administrator::{Day, PrivateKey, PublicKey};
use tempfile::TempDir;

/// The tests' project.
pub(crate) const PROJECT: &str = "office";

/// The origin of the tests' ledgers.
pub(crate) const ORIGIN: &str = "atomos-project/office";

/// The day every test signs on, unless it says otherwise.
pub(crate) const TODAY: &str = "2026-12-24";

/// Anna: the first administrator, `full`.
pub(crate) const ANNA: Person = Person([1; 16]);
/// Ben: `full`, from one person to two by the recovery key.
pub(crate) const BEN: Person = Person([2; 16]);
/// Carla: `enrol` on the whole project.
pub(crate) const CARLA: Person = Person([3; 16]);
/// Dora: `full`, granted by Anna and Ben.
pub(crate) const DORA: Person = Person([4; 16]);

/// A day.
pub(crate) fn day(written: &str) -> Day {
    written.parse().expect("a day")
}

/// Milliseconds since the epoch at noon of `day`: when the register's
/// writer logs an act of that day.
pub(crate) fn noon(written: &str) -> u64 {
    u64::try_from(day(written).number()).expect("after 1970") * 86_400_000 + 43_200_000
}

/// A replica's signer of checkpoints, from the seed `[seed; 32]`.
pub(crate) fn signer_of(seed: u8) -> Composite {
    Composite::new(ORIGIN, &Key::new(Box::new([seed; 32]))).expect("a composite key")
}

/// A digest that names something no entry is: a tree, a plan.
pub(crate) fn named(what: &str) -> Digest {
    Digest::of("atomos test", what.as_bytes())
}

/// A new key.
pub(crate) fn key() -> PrivateKey {
    PrivateKey::generate().expect("a key")
}

/// Its public half.
pub(crate) fn public(key: &PrivateKey) -> PublicKey {
    key.public().expect("a public key")
}

/// `right` on the whole project.
pub(crate) fn holding(right: Right) -> Grants {
    Grants::new(vec![Grant {
        right,
        scope: Scope::Project,
    }])
    .expect("a grant")
}

/// The day the keys the tests grant expire on, unless a test says
/// otherwise: far beyond every day a test signs on.
pub(crate) const EXPIRES: &str = "2099-12-31";

/// A project's admission register in a directory of its own, its writer,
/// and the keys it grants: Anna's, the recovery key, Ben's, Carla's and
/// Dora's.
pub(crate) struct Office {
    _directory: TempDir,
    pub(crate) kept: Kept<Composite>,
    pub(crate) anna: PrivateKey,
    pub(crate) recovery: PrivateKey,
    pub(crate) ben: PrivateKey,
    pub(crate) carla: PrivateKey,
    pub(crate) dora: PrivateKey,
    /// The velocity brake's limits each act is logged under: the defaults,
    /// unless a test raises or lowers them.
    pub(crate) limits: Limits,
}

impl Office {
    /// Anna's register, founded on `founded`: her own grant of `full` and
    /// the recovery key she names: its one administrator, as a project
    /// of one person has, with a plane or without (D-20261227-1526-31).
    pub(crate) fn founded(founded: &str) -> Self {
        let directory = tempfile::tempdir().expect("a directory");
        let signer = Composite::new(&origin(PROJECT), &Key::new(Box::new([9; 32])))
            .expect("the register's key");
        let kept = Kept::open(directory.path(), signer, PROJECT).expect("the register");
        let mut office = Self {
            _directory: directory,
            kept,
            anna: key(),
            recovery: key(),
            ben: key(),
            carla: key(),
            dora: key(),
            limits: Limits::default(),
        };
        let anna = office.anna.clone();
        office.grant(&anna, ANNA, Grants::full(), &[&anna], founded);
        let recovery = public(&office.recovery);
        let about = office.kept.register().key_id(&recovery);
        office.log(
            Acting::Recovery,
            about,
            Acted::Recovery(recovery),
            &[&anna],
            founded,
        );
        office
    }

    /// The register with every administrator, each granted on `granted`:
    /// Ben by the recovery key, Carla and Dora by Anna and Ben.
    pub(crate) fn staffed(granted: &str) -> Self {
        let mut office = Self::founded(granted);
        let (anna, ben, carla, dora, recovery) = (
            office.anna.clone(),
            office.ben.clone(),
            office.carla.clone(),
            office.dora.clone(),
            office.recovery.clone(),
        );
        office.grant(&ben, BEN, Grants::full(), &[&recovery], granted);
        office.grant(
            &carla,
            CARLA,
            holding(Right::Enrol),
            &[&anna, &ben],
            granted,
        );
        office.grant(&dora, DORA, Grants::full(), &[&anna, &ben], granted);
        office
    }

    /// The register as read whole.
    pub(crate) fn read(&self) -> Read {
        self.kept.read().clone()
    }

    /// The register's size.
    pub(crate) fn size(&self) -> u64 {
        self.kept.read().checkpoint.size
    }

    /// The register's head now, as an entry names it.
    pub(crate) fn head(&self) -> Seen {
        let checkpoint = &self.kept.read().checkpoint;
        Seen {
            size: checkpoint.size,
            root: checkpoint.root,
        }
    }

    /// The register's head at `size`, as an entry names it.
    pub(crate) fn head_at(&self, size: u64) -> Seen {
        Seen {
            size,
            root: self.kept.read().root(size).expect("a size it held"),
        }
    }

    /// The act of `kind` about the administrator's key `about`, carrying
    /// `body`, signed by `keys` and logged at noon of `day`: the test fails
    /// where it is refused.
    pub(crate) fn log(
        &mut self,
        kind: Acting,
        about: atomos_register::identity::Id,
        body: Acted,
        keys: &[&PrivateKey],
        day: &str,
    ) {
        let act = Act {
            project: PROJECT.to_owned(),
            kind,
            id: ActId::new().expect("an id"),
            subject: Subject::Administrator,
            about,
            body,
        };
        let (first, rest) = keys.split_first().expect("a signer");
        let mut signed = act.signed(first).expect("signed");
        for key in rest {
            signed.cosign(key).expect("cosigned");
        }
        self.kept
            .offer(signed, noon(day), &self.limits)
            .unwrap_or_else(|error| panic!("refused: {}", atomos_error::said(&error)));
    }

    /// `key` granted to `person` with `rights`, expiring on [`EXPIRES`].
    pub(crate) fn grant(
        &mut self,
        key: &PrivateKey,
        person: Person,
        rights: Grants,
        keys: &[&PrivateKey],
        day: &str,
    ) {
        self.grant_until(key, person, rights, keys, (day, EXPIRES));
    }

    /// `key` granted to `person` with `rights` on the first day of `days`,
    /// expiring on the second.
    pub(crate) fn grant_until(
        &mut self,
        key: &PrivateKey,
        person: Person,
        rights: Grants,
        keys: &[&PrivateKey],
        (day, expires): (&str, &str),
    ) {
        let key = public(key);
        let about = self.kept.register().key_id(&key);
        self.log(
            Acting::Grant,
            about,
            Acted::Grant {
                person,
                key,
                seeded: atomos_vault::administrator::seed::Seed::generate()
                    .expect("a seed")
                    .identity()
                    .and_then(|identity| identity.public())
                    .expect("its keys"),
                expires: self::day(expires),
                rights: rights.into(),
            },
            keys,
            day,
        );
    }

    /// The administrator's key `key` given `rights` from now, by `keys`.
    pub(crate) fn scope(
        &mut self,
        key: &PrivateKey,
        rights: Grants,
        keys: &[&PrivateKey],
        day: &str,
    ) {
        let about = self.kept.register().key_id(&public(key));
        self.log(Acting::Scope, about, Acted::Scope(rights.into()), keys, day);
    }

    /// An act of `kind` that carries nothing about the administrator's key
    /// `key` -- a removal, a suspension, a release -- by `keys`.
    pub(crate) fn bare(&mut self, kind: Acting, key: &PrivateKey, keys: &[&PrivateKey], day: &str) {
        let about = self.kept.register().key_id(&public(key));
        self.log(kind, about, Acted::Bare, keys, day);
    }
}

/// An entry of `body` made on `day` after the state's head, judged against
/// the register's newest head the state holds.
pub(crate) fn entry_on(state: &State, day: &str, body: Body) -> Entry {
    Entry {
        day: self::day(day),
        after: state.seen(),
        register: state.register_head(),
        body,
    }
}

/// `entry` signed by each of `signers`, in order: its bytes.
pub(crate) fn signed(entry: &Entry, signers: &[&PrivateKey]) -> Vec<u8> {
    let statement = entry.statement().expect("a statement");
    let (first, rest) = signers.split_first().expect("a signer");
    let mut signed = Signed::made(statement, first).expect("signed");
    for signer in rest {
        signed.sign(signer).expect("signed again");
    }
    signed.bytes()
}

/// The fields of a kind another row types: an incident closed has its
/// sentence why first.
pub(crate) fn fields(kind: Kind) -> Body {
    let key = if kind == Kind::IncidentClose {
        "why"
    } else {
        "subject"
    };
    Body::Fields {
        kind,
        fields: vec![Field::new(key, "what the row will type").expect("a field")],
    }
}

/// A version after `parent`.
pub(crate) fn version(parent: Option<Digest>, message: &str) -> Body {
    Body::Version {
        parent,
        tree: named(message),
        message: message.to_owned(),
    }
}
