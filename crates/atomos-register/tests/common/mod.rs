// SPDX-License-Identifier: Apache-2.0

//! What the crate's tests share: a project's register with its
//! administrators, and acts made and signed for it.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use std::collections::BTreeSet;
use std::sync::OnceLock;

use atomos_cryptography::identity::{Identity, Public as Seeded};
use atomos_ledger::key::Composite;
use atomos_register::act::{Act, ActId, Admission, Body, Kind, Person, Role, Signed};
use atomos_register::checkpoint::origin;
use atomos_register::identity::{Id, Subject};
use atomos_register::standing::Register;
use atomos_secret::Key;
use atomos_vault::administrator::rights::{Grant, Grants, Right, Scope};
use atomos_vault::administrator::{Day, PrivateKey, PublicKey};

/// The tests' project.
pub(crate) const PROJECT: &str = "office";

/// The register's checkpoint signer from the seed `[seed; 32]`.
pub(crate) fn signer(seed: u8) -> Composite {
    Composite::new(&origin(PROJECT), &Key::new(Box::new([seed; 32]))).expect("a composite key")
}

/// A new key.
pub(crate) fn key() -> PrivateKey {
    PrivateKey::generate().expect("a key")
}

/// Its public half.
pub(crate) fn public(key: &PrivateKey) -> PublicKey {
    key.public().expect("a public key")
}

/// The public halves of the keys one fixed seed makes, as a grant carries
/// them: made once, for a composite signer's key is dear to make.
pub(crate) fn seeded() -> Seeded {
    static SEEDED: OnceLock<Seeded> = OnceLock::new();
    SEEDED
        .get_or_init(|| {
            Identity::from_seed(&atomos_secret::SecretBox::new(Box::new([7; 32])))
                .and_then(|identity| identity.public())
                .expect("an identity")
        })
        .clone()
}

/// The person `number`.
pub(crate) fn person(number: u8) -> Person {
    Person([number; 16])
}

/// `right` on the whole project.
pub(crate) fn on_project(right: Right) -> Grants {
    Grants::new(vec![Grant {
        right,
        scope: Scope::Project,
    }])
    .expect("grants")
}

/// `right` at the sites `sites`.
pub(crate) fn at_sites(right: Right, sites: &[&str]) -> Grants {
    Grants::new(vec![Grant {
        right,
        scope: Scope::Sites(
            sites
                .iter()
                .map(|site| (*site).to_owned())
                .collect::<BTreeSet<_>>(),
        ),
    }])
    .expect("grants")
}

/// An act of `kind` about `about`, a `subject`, carrying `body`, with a new
/// id.
pub(crate) fn act(kind: Kind, subject: Subject, about: Id, body: Body) -> Act {
    Act {
        project: PROJECT.to_owned(),
        kind,
        id: ActId::new().expect("an id"),
        subject,
        about,
        body,
    }
}

/// `act` signed by each of `keys`, in order.
pub(crate) fn signed(act: Act, keys: &[&PrivateKey]) -> Signed {
    let (first, rest) = keys.split_first().expect("a signer");
    let mut signed = act.signed(first).expect("signed");
    for key in rest {
        signed.cosign(key).expect("cosigned");
    }
    signed
}

/// The day every key the tests grant expires on.
pub(crate) fn expires() -> Day {
    "2027-12-25".parse().expect("a day")
}

/// The grant of `key` to `person` with `rights`, expiring on [`expires`].
pub(crate) fn grant(register: &Register, key: &PrivateKey, person: Person, rights: Grants) -> Act {
    let key = public(key);
    act(
        Kind::Grant,
        Subject::Administrator,
        register.key_id(&key),
        Body::Grant {
            person,
            key,
            seeded: seeded(),
            expires: expires(),
            rights: rights.into(),
        },
    )
}

/// The naming of `key` as the recovery key.
pub(crate) fn recovery(register: &Register, key: &PrivateKey) -> Act {
    let key = public(key);
    act(
        Kind::Recovery,
        Subject::Administrator,
        register.key_id(&key),
        Body::Recovery(key),
    )
}

/// The renewal of the key `replaces` to `key`, of `person` with `rights`.
pub(crate) fn renewal(
    register: &Register,
    (replaces, key): (&PrivateKey, &PrivateKey),
    person: Person,
    rights: Grants,
) -> Act {
    let key = public(key);
    act(
        Kind::Renewal,
        Subject::Administrator,
        register.key_id(&key),
        Body::Renewal {
            replaces: register.key_id(&public(replaces)),
            person,
            key,
            seeded: seeded(),
            expires: "2028-12-25".parse().expect("a day"),
            rights: rights.into(),
        },
    )
}

/// An admission of a `kind` named `name` at `site`, of `role`, owned by
/// `owner`: its identity the name's bytes.
pub(crate) fn admission(
    kind: Subject,
    name: &str,
    site: Option<&str>,
    role: Role,
    owner: Option<&PrivateKey>,
) -> (Id, Admission) {
    let identity = format!("identity of {name}").into_bytes();
    (
        Id::of(PROJECT, kind, &identity),
        Admission {
            identity,
            name: Some(name.to_owned()),
            site: site.map(str::to_owned),
            class: None,
            owner: owner.map(public),
            role,
            checkpoint: None,
            device: None,
            keys: Vec::new(),
        },
    )
}

/// An act of `kind` that carries nothing about `about`, a `subject`.
pub(crate) fn bare(kind: Kind, subject: Subject, about: Id) -> Act {
    act(kind, subject, about, Body::Bare)
}

/// The administrators of the tests' project and its recovery key.
pub(crate) struct Office {
    /// The register.
    pub(crate) register: Register,
    /// The recovery key.
    pub(crate) recovery: PrivateKey,
    /// Anna's first key: `full`, the first administrator.
    pub(crate) anna: PrivateKey,
    /// Anna's second key: `full`.
    pub(crate) anna_second: PrivateKey,
    /// Ben's key: `full`.
    pub(crate) ben: PrivateKey,
    /// Carla's key: `lock` at the site berlin.
    pub(crate) carla: PrivateKey,
    /// Dora's key: `enrol` on the whole project.
    pub(crate) dora: PrivateKey,
}

/// Anna, Ben, Carla and Dora.
pub(crate) const ANNA: Person = Person([1; 16]);
/// Ben.
pub(crate) const BEN: Person = Person([2; 16]);
/// Carla.
pub(crate) const CARLA: Person = Person([3; 16]);
/// Dora.
pub(crate) const DORA: Person = Person([4; 16]);

impl Office {
    /// The project with only Anna's first key, granted by itself, and the
    /// recovery key it names.
    pub(crate) fn founded() -> Self {
        let recovery = key();
        let mut register = Register::new(PROJECT);
        let anna = key();
        let founding = grant(&register, &anna, ANNA, Grants::full());
        register
            .apply(&signed(founding, &[&anna]))
            .expect("the founding grant");
        let named = self::recovery(&register, &recovery);
        register
            .apply(&signed(named, &[&anna]))
            .expect("the recovery key named by the lone administrator");
        Self {
            register,
            recovery,
            anna,
            anna_second: key(),
            ben: key(),
            carla: key(),
            dora: key(),
        }
    }

    /// The project with every administrator on the list: Ben by the
    /// recovery key (from one person to two), the rest by Anna and Ben.
    pub(crate) fn staffed() -> Self {
        let mut office = Self::founded();
        let ben = grant(&office.register, &office.ben, BEN, Grants::full());
        office.apply(ben, &[&office.recovery.clone()]);
        for (key, person, rights) in [
            (office.anna_second.clone(), ANNA, Grants::full()),
            (
                office.carla.clone(),
                CARLA,
                at_sites(Right::Lock, &["berlin"]),
            ),
            (office.dora.clone(), DORA, on_project(Right::Enrol)),
        ] {
            let act = grant(&office.register, &key, person, rights);
            let (anna, ben) = (office.anna.clone(), office.ben.clone());
            office.apply(act, &[&anna, &ben]);
        }
        office
    }

    /// `act` signed by `keys` and applied: the test fails where it is
    /// refused.
    pub(crate) fn apply(&mut self, act: Act, keys: &[&PrivateKey]) {
        let kind = act.kind.clone();
        self.register
            .apply(&signed(act, keys))
            .unwrap_or_else(|refusal| {
                panic!(
                    "the {kind} act is refused: {}",
                    atomos_error::said(&refusal)
                )
            });
    }

    /// A machine of `kind` named `name` at `site`, of `role`, owned by
    /// `owner`, admitted by Dora: its id.
    pub(crate) fn admit(
        &mut self,
        kind: Subject,
        name: &str,
        site: Option<&str>,
        role: Role,
        owner: Option<&PrivateKey>,
    ) -> Id {
        let (id, admission) = admission(kind, name, site, role, owner);
        let dora = self.dora.clone();
        self.apply(
            act(Kind::Admit, kind, id, Body::Admission(admission)),
            &[&dora],
        );
        id
    }

    /// A subject of `kind` named `name` admitted by Anna's `full`: its id.
    pub(crate) fn admit_by_full(&mut self, kind: Subject, name: &str) -> Id {
        let (id, admission) = admission(kind, name, None, Role::Infrastructure, None);
        let anna = self.anna.clone();
        self.apply(
            act(Kind::Admit, kind, id, Body::Admission(admission)),
            &[&anna],
        );
        id
    }
}
