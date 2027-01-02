// SPDX-License-Identifier: Apache-2.0

//! The project's administrators (decision 0057, Q-349): the one list of who
//! is one, and what each may do. Each is a person with a mail address and a
//! public key, the day it was made and the day it expires, and -- once
//! admitted -- the rights of the fixed catalogue they hold and the
//! signature of the administrator who admitted them to those rights
//! (decision 0096). Nothing but this list decides who is an administrator
//! or what they may do: where the project's plane runs atomos Identity, a
//! membership of its groups proposes one, and only an administrator's
//! signature here makes them one (D-20261227-1526-31, D-20261228-0305-4;
//! Q-392 as changed 2026-12-28).
//!
//! ```yaml
//! administrators:
//!   - name: nick
//!     mail: nick@example.org
//!     key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAID6DYPdutFFRzyN7Dd21NItmXusqxONngsVrKPwy3VOk
//!     created: 2026-12-12
//!     expires: 2027-12-12
//!     rights:
//!       - right: full
//!     admitted:
//!       by: nick
//!       signature: |
//!         -----BEGIN SSH SIGNATURE-----
//!         ...
//!         -----END SSH SIGNATURE-----
//! ```
//!
//! An entry without `admitted` is a person who asked to be one, by `atomos
//! admin init`, and is not yet: they hold no right, their key signs nothing,
//! and the vault is not theirs until an administrator admits them with
//! `atomos admin add`, granting their rights. The project's first
//! administrator admits themselves, to `full`, and only they may: every
//! other admission is by an administrator who holds `full`, whose own
//! admission leads back to the first. A right other than `full` may be held
//! on named machines or sites alone:
//!
//! ```yaml
//!   - name: anna
//!     mail: anna@example.org
//!     external: true
//!     key: ssh-ed25519 AAAA...
//!     created: 2026-12-13
//!     expires: 2027-12-13
//!     rights:
//!       - right: diagnostics
//!       - right: lock
//!         sites: [berlin]
//!     admitted:
//!       by: nick
//!       signature: |
//!         ...
//! ```
//!
//! `external` says the person is none of the organisation's staff -- a
//! contractor, a service provider -- which the project acknowledges
//! (`external-administrator`).
//!
//! A key expires (Q-389), and its holder renews it with `atomos key rotate
//! administrator` before it does, or within [`GRACE`] days after: the entry takes the new
//! key and its days, and `renewed` keeps each key before, oldest first, with
//! that key's signature over the entry that followed it. The admission is
//! over the entry as it was admitted -- the first of `renewed`, where there
//! is one -- so that the chain from it to the key the entry names now is
//! checked link by link:
//!
//! ```yaml
//! administrators:
//!   - name: nick
//!     key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFTitnLveJ/fG2MDu/u1p2Kku7hOELB6oRIPr5z4eHM/
//!     created: 2027-12-01
//!     expires: 2028-12-01
//!     admitted:
//!       by: nick
//!       signature: |
//!         ...
//!     renewed:
//!       - key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAID6DYPdutFFRzyN7Dd21NItmXusqxONngsVrKPwy3VOk
//!         created: 2026-12-12
//!         expires: 2027-12-12
//!         signature: |
//!           ...
//! ```
//!
//! An administrator who admits another again -- one who renews their own
//! key, or stands in for one removed -- signs that entry as it is now, and
//! its `renewed` goes: the chain is theirs to vouch for from then.
//!
//! Every change atomos makes to the list, and to the recovery key beside
//! it, is written by [`change`].

pub mod change;

use atomos_brake::kept::NAME;
use atomos_cryptography::identity::{Component, Public as Seeded};
use atomos_vault::administrator::rights::{Grant, Grants, Refused, Right, Scope};
use atomos_vault::administrator::{self, Appointment, Day, GRACE, PublicKey, Signature};
use atomos_yaml::Spanned;
use serde::Deserialize;

use super::at;
use super::units;
use crate::error::{Error, Location};
use crate::schema::registry::{Absence, Block, Described, Field, Kind};
use crate::warnings::{self, Warning};

/// How many days before an administrator's key expires every command that
/// reads the project says so (Q-389): a month, in which the person renews
/// it at leisure.
pub const REMINDED: i64 = 30;

/// What an entry without the keys its seed makes is: the three are
/// written together by `atomos admin init` with the entry's key's proof
/// that they are its holder's, and read by the administrator who admits
/// the person into the register's grant (decision 0452).
const SEEDED_ABSENT: &str = "none, for an entry the register's grant does not need them for: \
    written together with `proof` by `atomos admin init`, never by hand";

/// What an entry without the proof of the keys its seed makes is: the
/// proof is written with them, and only with them.
const PROOF_ABSENT: &str = "none, where the entry names no keys of a seed: written with them by `atomos admin init`, \
     never by hand";

/// One administrator, as the project file lists them.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Administrator {
    /// Described in [`Self::BLOCK`] as `name`.
    pub name: Spanned<String>,
    /// Described in [`Self::BLOCK`] as `mail`.
    pub mail: Spanned<String>,
    /// Described in [`Self::BLOCK`] as `external`.
    #[serde(default)]
    pub external: Option<Spanned<bool>>,
    /// Described in [`Self::BLOCK`] as `key`.
    pub key: Spanned<String>,
    /// Described in [`Self::BLOCK`] as `created`.
    pub created: Spanned<String>,
    /// Described in [`Self::BLOCK`] as `expires`.
    pub expires: Spanned<String>,
    /// Described in [`Self::BLOCK`] as `signing`.
    ///
    /// Decision 0452.
    #[serde(default)]
    pub signing: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `recipient`.
    ///
    /// Decision 0452.
    #[serde(default)]
    pub recipient: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `login`.
    ///
    /// Decision 0452.
    #[serde(default)]
    pub login: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `proof`.
    ///
    /// Decision 0452.
    #[serde(default)]
    pub proof: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `rights`.
    ///
    /// Decision 0096.
    #[serde(default)]
    pub rights: Vec<Granted>,
    /// Described in [`Self::BLOCK`] as `admitted`.
    #[serde(default)]
    pub admitted: Option<Admission>,
    /// Described in [`Self::BLOCK`] as `renewed`.
    #[serde(default)]
    pub renewed: Vec<KeyRenewal>,
}

impl Described for Administrator {
    const BLOCK: &'static Block = {
        let (name, mail, external, key, created, expires, seeded, rights, admitted, renewed) =
            match None::<&Self> {
                Some(Self {
                    name,
                    mail,
                    external,
                    key,
                    created,
                    expires,
                    signing,
                    recipient,
                    login,
                    proof,
                    rights,
                    admitted,
                    renewed,
                }) => (
                    Some(name),
                    Some(mail),
                    Some(external),
                    Some(key),
                    Some(created),
                    Some(expires),
                    Some((signing, recipient, login, proof)),
                    Some(rights),
                    Some(admitted),
                    Some(renewed),
                ),
                None => (None, None, None, None, None, None, None, None, None, None),
            };
        let (signing, recipient, login, proof) = match seeded {
            Some((signing, recipient, login, proof)) => {
                (Some(signing), Some(recipient), Some(login), Some(proof))
            }
            None => (None, None, None, None),
        };
        &Block {
            name: "Administrator",
            help: "An administrator of the project: a person, their keys and the rights they \
                   hold, signed by the administrator who admitted them.",
            closed: true,
            fields: &[
                Field::of(
                    name,
                    "name",
                    Kind::Record,
                    Absence::Refused(
                        "written by atomos's admin commands and signed; never by hand",
                    ),
                    "The administrator's name in the project.",
                )
                .naming("an administrator's name"),
                Field::of(
                    mail,
                    "mail",
                    Kind::Record,
                    Absence::Refused(
                        "written by atomos's admin commands and signed by the admission; never by \
                            hand",
                    ),
                    "The administrator's mail address, where they are told what needs them.",
                )
                .naming("a mail address"),
                Field::of(
                    external,
                    "external",
                    Kind::Record,
                    Absence::Filled(
                        "false: staff, a person of the organisation's own; written by atomos's \
                            admin commands and signed by the admission",
                    ),
                    "Whether the administrator is none of the organisation's staff -- a \
                        contractor, a service provider -- which the project acknowledges.",
                ),
                Field::of(
                    key,
                    "key",
                    Kind::Record,
                    Absence::Refused(
                        "written by atomos's admin commands and signed; never by hand",
                    ),
                    "The administrator's public key, as OpenSSH writes it, `ssh-ed25519 \
                        <base64>`.",
                )
                .naming("an OpenSSH public key"),
                Field::of(
                    created,
                    "created",
                    Kind::Record,
                    Absence::Refused(
                        "written by atomos's admin commands and signed; never by hand",
                    ),
                    "The day the administrator's key was made, `YYYY-MM-DD`.",
                )
                .naming("a day"),
                Field::of(
                    expires,
                    "expires",
                    Kind::Record,
                    Absence::Refused(
                        "written by atomos's admin commands and signed; never by hand",
                    ),
                    "The day the administrator's key expires, `YYYY-MM-DD`: it signs until the \
                        day before.",
                )
                .naming("a day"),
                Field::of(
                    signing,
                    "signing",
                    Kind::Record,
                    Absence::Nothing(SEEDED_ABSENT),
                    "The composite signing key the administrator's seed makes: its \
                        `SubjectPublicKeyInfo` in base64.",
                )
                .naming("a base64 public key"),
                Field::of(
                    recipient,
                    "recipient",
                    Kind::Record,
                    Absence::Nothing(SEEDED_ABSENT),
                    "The HPKE recipient key the administrator's seed makes, in base64.",
                )
                .naming("a base64 public key"),
                Field::of(
                    login,
                    "login",
                    Kind::Record,
                    Absence::Nothing(SEEDED_ABSENT),
                    "The SSH login key the administrator's seed makes, as OpenSSH writes it, \
                        `ssh-ed25519 <base64>`.",
                )
                .naming("an OpenSSH public key"),
                Field::of(
                    proof,
                    "proof",
                    Kind::Record,
                    Absence::Nothing(PROOF_ABSENT),
                    "The entry's key vouching for the three keys its seed makes: its signature \
                        over the entry and them, armoured as `ssh-keygen -Y sign -n \
                        atomos-administrator-seeded` writes it.",
                )
                .naming("an SSH signature"),
                Field::of(
                    rights,
                    "rights",
                    Kind::Record,
                    Absence::Nothing(
                        "none, for a person who asked and is not admitted yet; refused for an \
                            administrator: written by atomos's admin commands and signed by the \
                            admission",
                    ),
                    "The rights an administrator holds from their admission on, each held on \
                        every machine of the project or on the machines or at the sites it \
                        names.",
                ),
                Field::of(
                    admitted,
                    "admitted",
                    Kind::Record,
                    Absence::Nothing(
                        "none: a person who asks to be admitted and is not yet, who holds no \
                            rights; written by atomos's admin commands and signed -- the first \
                            administrator's naming themselves as the one who admitted them",
                    ),
                    "Who admitted them to those rights, and their signature over this entry -- \
                        over the first of `renewed`, where the key was renewed since.",
                ),
                Field::of(
                    renewed,
                    "renewed",
                    Kind::Record,
                    Absence::Nothing("none: never renewed"),
                    "The keys an administrator held before the current one, oldest first, each \
                        with the days it was valid and its signature renewing it to the next.",
                ),
            ],
        }
    };
}

/// A key an administrator held before, and its signature over the entry of
/// the key that renewed it (Q-389).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyRenewal {
    /// Described in [`Self::BLOCK`] as `key`.
    pub key: Spanned<String>,
    /// Described in [`Self::BLOCK`] as `created`.
    pub created: Spanned<String>,
    /// Described in [`Self::BLOCK`] as `expires`.
    pub expires: Spanned<String>,
    /// Described in [`Self::BLOCK`] as `signature`.
    pub signature: Spanned<String>,
}

impl Described for KeyRenewal {
    const BLOCK: &'static Block = {
        let (key, created, expires, signature) = match None::<&Self> {
            Some(Self {
                key,
                created,
                expires,
                signature,
            }) => (Some(key), Some(created), Some(expires), Some(signature)),
            None => (None, None, None, None),
        };
        &Block {
            name: "KeyRenewal",
            help: "A key an administrator held before, and its signature over the entry of the key \
                that renewed it.",
            closed: true,
            fields: &[
                Field::of(
                    key,
                    "key",
                    Kind::Record,
                    Absence::Refused(
                        "written by atomos's admin commands and signed; never by hand",
                    ),
                    "The earlier key's public half, as OpenSSH writes it.",
                )
                .naming("an OpenSSH public key"),
                Field::of(
                    created,
                    "created",
                    Kind::Record,
                    Absence::Refused(
                        "written by atomos's admin commands and signed; never by hand",
                    ),
                    "The day the earlier key was made, `YYYY-MM-DD`.",
                )
                .naming("a day"),
                Field::of(
                    expires,
                    "expires",
                    Kind::Record,
                    Absence::Refused(
                        "written by atomos's admin commands and signed; never by hand",
                    ),
                    "The day the earlier key expired, `YYYY-MM-DD`.",
                )
                .naming("a day"),
                Field::of(
                    signature,
                    "signature",
                    Kind::Record,
                    Absence::Refused(
                        "written by atomos's admin commands and signed; never by hand",
                    ),
                    "Its signature over the entry of the next key, armoured as `ssh-keygen -Y sign \
                        -n atomos-administrator-renewal` writes it.",
                )
                .naming("an SSH signature"),
            ],
        }
    };
}

impl Administrator {
    /// Whether the entry says the person is external: `external: true`, and
    /// staff where it is not written.
    #[must_use]
    pub fn is_external(&self) -> bool {
        self.external
            .as_ref()
            .is_some_and(|external| external.value)
    }
}

/// One right granted to an administrator, and where it is held: on every
/// machine of the project, on the machines named, or at the sites named.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Granted {
    /// Described in [`Self::BLOCK`] as `right`.
    pub right: Spanned<String>,
    /// Described in [`Self::BLOCK`] as `machines`.
    #[serde(default)]
    pub machines: Option<Spanned<Vec<Spanned<String>>>>,
    /// Described in [`Self::BLOCK`] as `sites`.
    #[serde(default)]
    pub sites: Option<Spanned<Vec<Spanned<String>>>>,
}

impl Described for Granted {
    const BLOCK: &'static Block = {
        let (right, machines, sites) = match None::<&Self> {
            Some(Self {
                right,
                machines,
                sites,
            }) => (Some(right), Some(machines), Some(sites)),
            None => (None, None, None),
        };
        &Block {
            name: "Granted",
            help: "One right granted to an administrator, and where it is held: on every machine \
                of the project, on the machines named, or at the sites named.",
            closed: true,
            fields: &[
                Field::of(
                    right,
                    "right",
                    Kind::Record,
                    Absence::Refused(
                        "written by atomos's admin commands and signed; never by hand",
                    ),
                    "One right of the fixed catalogue an administrator holds, `full`, `rollout`, \
                        `enrol`, `diagnostics` or `lock`.",
                )
                .naming("a right's word"),
                Field::of(
                    machines,
                    "machines",
                    Kind::Record,
                    Absence::Filled(
                        "every machine of the project, where `sites` is not written either",
                    ),
                    "The machines it is held on, by their names in the project.",
                )
                .naming("machine names"),
                Field::of(
                    sites,
                    "sites",
                    Kind::Record,
                    Absence::Filled(
                        "every machine of the project, where `machines` is not written either",
                    ),
                    "The sites at whose machines it is held.",
                )
                .naming("site names"),
            ],
        }
    };
}

/// The machines and sites of the project, by name: what a right's scope may
/// name.
#[derive(Debug, Clone, Copy, Default)]
pub struct Places<'a> {
    /// The machines' names.
    pub machines: &'a [&'a str],
    /// The sites' names.
    pub sites: &'a [&'a str],
}

/// An administrator's admission of another: who, and their signature.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Admission {
    /// Described in [`Self::BLOCK`] as `by`.
    pub by: Spanned<String>,
    /// Described in [`Self::BLOCK`] as `signature`.
    pub signature: Spanned<String>,
}

impl Described for Admission {
    const BLOCK: &'static Block = {
        let (by, signature) = match None::<&Self> {
            Some(Self { by, signature }) => (Some(by), Some(signature)),
            None => (None, None),
        };
        &Block {
            name: "Admission",
            help: "An administrator's admission of another: who, and their signature.",
            closed: true,
            fields: &[
                Field::of(
                    by,
                    "by",
                    Kind::Record,
                    Absence::Refused(
                        "written by atomos's admin commands and signed; never by hand",
                    ),
                    "The administrator who signed the admission, by name.",
                )
                .naming("an administrator's name"),
                Field::of(
                    signature,
                    "signature",
                    Kind::Record,
                    Absence::Refused(
                        "written by atomos's admin commands and signed; never by hand",
                    ),
                    "Their signature over the entry, armoured as `ssh-keygen -Y sign` writes it.",
                )
                .naming("an SSH signature"),
            ],
        }
    };
}

/// A refusal of one field of an administrator's entry, or of the recovery
/// key's.
pub(super) fn invalid(
    path: &str,
    location: Location,
    field: &str,
    (problem, expected): (&str, &str),
    found: String,
    remedy: &str,
) -> Error {
    crate::error::Invalid {
        path: path.to_owned(),
        location,
        field: field.to_owned(),
        problem: problem.to_owned(),
        expected: expected.to_owned(),
        found,
        remedy: remedy.to_owned(),
    }
    .at()
}

/// An entry as atomos's own record of it: its key and its days read.
///
/// # Errors
///
/// [`Error`] at the field that is not what it says it is: a key that is no
/// administrator's, a day the calendar does not have, or one that expires
/// before it was made.
pub fn read(path: &str, entry: &Administrator) -> Result<administrator::Administrator, Error> {
    record(
        path,
        &entry.name.value,
        (&entry.key, &entry.created, &entry.expires),
        "administrators",
    )
}

/// The public halves of the keys `entry`'s seed makes (decision 0452),
/// where it names them: `signing`, `recipient` and `login`, the three
/// together with `proof`, the entry's key vouching for them -- so that
/// nobody who writes the file puts other keys in their place.
///
/// # Errors
///
/// [`Error`] at the first of the four that is not what it is, or where
/// one is written without the others.
pub fn seeded(path: &str, entry: &Administrator) -> Result<Option<Seeded>, Error> {
    const WRITTEN: &str = "write the four as `atomos admin init` wrote them, or run it again";
    let fields = [
        ("signing", entry.signing.as_ref()),
        ("recipient", entry.recipient.as_ref()),
        ("login", entry.login.as_ref()),
        ("proof", entry.proof.as_ref()),
    ];
    let [Some(signing), Some(recipient), Some(login), Some(proof)] = fields.map(|(_, field)| field)
    else {
        return match fields
            .iter()
            .find_map(|(name, field)| field.map(|field| (name, field)))
        {
            None => Ok(None),
            Some((name, field)) => Err(invalid(
                path,
                at(field),
                &format!("administrators.{name}"),
                (
                    "one of the keys a seed makes, or their proof, without the others",
                    "`signing`, `recipient`, `login` and `proof` together, or none of them",
                ),
                format!("{}'s entry", entry.name.value),
                WRITTEN,
            )),
        };
    };
    let seeded = match Seeded::read([&signing.value, &recipient.value, &login.value]) {
        Ok(seeded) => seeded,
        Err(which) => {
            let (name, field, what) = match which {
                Component::Signing => ("signing", signing, "composite signing key"),
                Component::Recipient => ("recipient", recipient, "HPKE recipient key"),
                Component::Login => ("login", login, "SSH login key"),
            };
            return Err(invalid(
                path,
                at(field),
                &format!("administrators.{name}"),
                (
                    "not the key its name says",
                    "the key as `atomos admin init` wrote it, on one line",
                ),
                format!("{}'s {what}", entry.name.value),
                WRITTEN,
            ));
        }
    };
    let record = read(path, entry)?;
    Signature::read(&proof.value)
        .and_then(|signature| record.is_seeding(&signature, &seeded))
        .map_err(|error| {
            invalid(
                path,
                at(proof),
                "administrators.proof",
                (
                    "not the entry's key vouching for the keys beside it",
                    "the proof `atomos admin init` wrote with them",
                ),
                atomos_error::said(&error),
                "the keys of a seed are written by its holder with `atomos admin init`, whose \
                 key vouches for them; keys written by anyone else are not theirs: remove the \
                 four, and let the holder run it again",
            )
        })?;
    Ok(Some(seeded))
}

/// The keys `entry` held before the one it names, oldest first, as atomos's
/// own records of them.
///
/// # Errors
///
/// As [`read`], at the field of `renewed`.
pub fn renewed(
    path: &str,
    entry: &Administrator,
) -> Result<Vec<administrator::Administrator>, Error> {
    entry
        .renewed
        .iter()
        .map(|renewal| {
            record(
                path,
                &entry.name.value,
                (&renewal.key, &renewal.created, &renewal.expires),
                "administrators.renewed",
            )
        })
        .collect()
}

/// What `entry`'s admission vouches for beside its key (decision 0096): its
/// mail address, whether it is external, and its rights, each scope's names
/// those of `places`.
///
/// # Errors
///
/// [`Error`] at the field that is wrong: a mail that is no address, a right
/// the catalogue lacks, a scope of machines and sites both, a name no
/// machine or site has or one named twice, and grants the catalogue refuses
/// -- a right twice, `full` narrowed or beside another, a right on nothing.
pub fn appointment(
    path: &str,
    entry: &Administrator,
    places: Places<'_>,
) -> Result<Appointment, Error> {
    if !units::is_mail(&entry.mail.value) {
        return Err(invalid(
            path,
            at(&entry.mail),
            "administrators.mail",
            (
                "not a mail address",
                "local@domain: atoms joined by dots, `@`, and a domain of two labels or more in \
                 lowercase ASCII",
            ),
            format!("{:?}", entry.mail.value),
            "the address alone, as `nick@example.org`: no name around it, no quotes, no \
             comment",
        ));
    }
    let mut grants = Vec::with_capacity(entry.rights.len());
    for granted in &entry.rights {
        let right = Right::read(&granted.right.value).ok_or_else(|| {
            invalid(
                path,
                at(&granted.right),
                "administrators.rights.right",
                (
                    "not a right of atomos's catalogue",
                    "full, rollout, enrol, diagnostics or lock",
                ),
                format!("{:?}", granted.right.value),
                "atomos defines the rights, and a project grants them: it defines none of its own \
                 (decision 0096)",
            )
        })?;
        let scope = match (&granted.machines, &granted.sites) {
            (None, None) => Scope::Project,
            (Some(machines), None) => Scope::Machines(scoped(
                path,
                machines,
                ("administrators.rights.machines", "machine"),
                places.machines,
            )?),
            (None, Some(sites)) => Scope::Sites(scoped(
                path,
                sites,
                ("administrators.rights.sites", "site"),
                places.sites,
            )?),
            (Some(_), Some(sites)) => {
                return Err(invalid(
                    path,
                    at(sites),
                    "administrators.rights.sites",
                    (
                        "a right held on machines and on sites at once",
                        "`machines` or `sites`, or neither for every machine",
                    ),
                    format!("{} on machines and on sites", granted.right.value),
                    "a right is held on the machines named, or on every machine at the sites \
                     named: grant it once, with one of them",
                ));
            }
        };
        grants.push(Grant { right, scope });
    }
    let rights = Grants::new(grants)
        .map_err(|refused| refusal(path, &entry.rights[refused.index()], &refused))?;
    Ok(Appointment {
        mail: entry.mail.value.clone(),
        external: entry.is_external(),
        rights,
    })
}

/// The names `written` gives a right's scope, each one of `known` -- the
/// project's machines or sites -- and once.
fn scoped(
    path: &str,
    written: &Spanned<Vec<Spanned<String>>>,
    (field, kind): (&str, &str),
    known: &[&str],
) -> Result<std::collections::BTreeSet<String>, Error> {
    let mut names = std::collections::BTreeSet::new();
    for name in &written.value {
        if !known.contains(&name.value.as_str()) {
            return Err(invalid(
                path,
                at(name),
                field,
                (
                    "nothing of the project's",
                    &format!("a {kind} of the project"),
                ),
                if known.is_empty() {
                    format!("{:?}, where the project declares no {kind}", name.value)
                } else {
                    format!(
                        "{:?}, where the project has {}",
                        name.value,
                        known.join(", ")
                    )
                },
                &format!("a right is held where the project says: name a {kind} it declares"),
            ));
        }
        if !names.insert(name.value.clone()) {
            return Err(invalid(
                path,
                at(name),
                field,
                ("a name twice", "each once"),
                format!("{:?}", name.value),
                "nothing is written twice",
            ));
        }
    }
    Ok(names)
}

/// What the catalogue's refusal of `entry`'s grants says, at the grant it
/// is about.
fn refusal(path: &str, granted: &Granted, refused: &Refused) -> Error {
    let (location, field) = match (refused, granted.machines.as_ref(), granted.sites.as_ref()) {
        (Refused::Nowhere(..), Some(names), _) => (at(names), "administrators.rights.machines"),
        (Refused::Nowhere(..), None, Some(names)) => (at(names), "administrators.rights.sites"),
        _ => (at(&granted.right), "administrators.rights.right"),
    };
    invalid(
        path,
        location,
        field,
        (
            "grants the catalogue refuses",
            "each right once, `full` alone and everywhere",
        ),
        refused.to_string(),
        "`full` holds every right on every machine; the others are granted once each, where \
         they are wanted (decision 0096)",
    )
}

/// A record of `name`'s key and days, as the fields under `prefix` write
/// them.
fn record(
    path: &str,
    name: &str,
    (key, created, expires): (&Spanned<String>, &Spanned<String>, &Spanned<String>),
    prefix: &str,
) -> Result<administrator::Administrator, Error> {
    let read_key = PublicKey::read(&key.value).map_err(|error| {
        invalid(
            path,
            at(key),
            &format!("{prefix}.key"),
            ("not an administrator's key", "ssh-ed25519 and its base64"),
            format!("{:?}: {}", key.value, atomos_error::said(&error)),
            "write the public key `atomos admin init` printed, as its `.pub` file has it",
        )
    })?;
    let day = |field: &Spanned<String>, name: &str| {
        field.value.parse::<Day>().map_err(|_| {
            invalid(
                path,
                at(field),
                &format!("{prefix}.{name}"),
                ("not a date", "YYYY-MM-DD, a day the calendar has"),
                format!("{:?}", field.value),
                "write the day as `atomos admin init` wrote it",
            )
        })
    };
    let record = administrator::Administrator {
        name: name.to_owned(),
        key: read_key,
        created: day(created, "created")?,
        expires: day(expires, "expires")?,
    };
    // The days a key has are the vault's one rule (`bounded`), which
    // answers `Backwards` or `Unbounded`: each said here at the field.
    record.bounded().map_err(|error| match error {
        administrator::Error::Backwards {
            created: made,
            expires: ends,
            ..
        } => invalid(
            path,
            at(expires),
            &format!("{prefix}.expires"),
            (
                "a key that expires before it was made",
                "a day after `created`",
            ),
            format!("{ends}, and it was made {made}"),
            "a key is good for a year at most (Q-389)",
        ),
        unbounded => invalid(
            path,
            at(expires),
            &format!("{prefix}.expires"),
            (
                "a key good for longer than a year",
                "a day a year after `created` at the latest",
            ),
            atomos_error::said(&unbounded),
            "a key is good for a year at most: a longer one would let a renewal backdated into \
             the grace of a key long expired reach today in one step; renew it with `atomos \
             key rotate administrator`",
        ),
    })?;
    Ok(record)
}

/// An entry read: the key it names, those it held before, oldest first, and
/// what its admission appoints it to.
struct Entry {
    /// The key it names now.
    current: administrator::Administrator,
    /// The keys before, oldest first.
    before: Vec<administrator::Administrator>,
    /// Its mail, whether it is external, and its rights.
    appointment: Appointment,
}

impl Entry {
    /// The entry as it was admitted: its first key's.
    fn first(&self) -> &administrator::Administrator {
        self.before.first().unwrap_or(&self.current)
    }
}

/// The list on its own terms: every name and every key once -- a key held
/// before as well -- each entry read, each renewal its key before's, and
/// every admission made by an administrator admitted themselves -- the
/// first by themselves, every other by another -- and their key's over the
/// entry as it was admitted.
///
/// # Errors
///
/// [`Error`] at the first field that is wrong.
pub fn validate(
    path: &str,
    list: &[Administrator],
    recovery: Option<&super::recovery::Recovery>,
    places: Places<'_>,
) -> Result<(), Error> {
    let mut read_entries = Vec::with_capacity(list.len());
    for entry in list {
        units::named(
            path,
            "administrators.name",
            &entry.name,
            NAME,
            "names an administrator, and an admission names them by it",
        )?;
        if entry.name.value == super::recovery::BY {
            return Err(invalid(
                path,
                at(&entry.name),
                "administrators.name",
                (
                    "the word an admission by the recovery key is written with",
                    "a name of a person",
                ),
                format!("{:?}", entry.name.value),
                "`admitted.by: recovery` says the recovery key admitted an entry: name the \
                 person otherwise",
            ));
        }
        let appointment = appointment(path, entry, places)?;
        granted(path, entry)?;
        seeded(path, entry)?;
        read_entries.push(Entry {
            current: read(path, entry)?,
            before: renewed(path, entry)?,
            appointment,
        });
    }
    let names: Vec<Spanned<String>> = list.iter().map(|entry| entry.name.clone()).collect();
    super::once(path, &names, "administrators.name", "administrator")?;
    // One person, one entry: a mail address is one person's, as a key is --
    // compared in lower case, as Identity compares one (REQ-IDENTITY-321),
    // so that one person written in two cases is one, and the owners are
    // counted once each (`crate::project::administration`).
    let mails: Vec<Spanned<String>> = list
        .iter()
        .map(|entry| {
            let mut mail = entry.mail.clone();
            mail.value.make_ascii_lowercase();
            mail
        })
        .collect();
    super::once(path, &mails, "administrators.mail", "mail address")?;
    // Each key once in the whole list, held now or before: a key renewed to
    // two successors, a chain written anew beside the one signed, or one
    // person's key in another's entry is refused at its second place,
    // naming the first.
    let mut held: Vec<(&PublicKey, &Spanned<String>, &str, &str)> = Vec::new();
    for (entry, keys) in list.iter().zip(&read_entries) {
        let every = entry
            .renewed
            .iter()
            .zip(&keys.before)
            .map(|(renewal, record)| (&record.key, &renewal.key, "administrators.renewed.key"))
            .chain([(&keys.current.key, &entry.key, "administrators.key")]);
        for (key, written, field) in every {
            if let Some((_, first, first_field, whose)) =
                held.iter().find(|(earlier, ..)| *earlier == key)
            {
                return Err(invalid(
                    path,
                    at(written),
                    field,
                    (
                        "the same key twice",
                        "each key once in the list, held now or before",
                    ),
                    format!(
                        "{key}, which {whose}'s entry names already, at line {} ({first_field})",
                        first.defined.line()
                    ),
                    "a key is one person's and renews to one successor: each administrator \
                     makes their own with `atomos admin init`, and renews it once with `atomos \
                     key rotate administrator`; a chain written anew, or a key renewed twice, \
                     is not theirs",
                ));
            }
            held.push((key, written, field, &entry.name.value));
        }
    }
    for (entry, keys) in list.iter().zip(&read_entries) {
        renewals(path, entry, keys)?;
    }
    admissions(path, list, &read_entries, recovery)
}

/// Every renewal of `entry`, whose keys `keys` are, checked: each the key
/// before's signature over the next entry, made on a day it renewed on.
fn renewals(path: &str, entry: &Administrator, keys: &Entry) -> Result<(), Error> {
    if let (Some(first), None) = (entry.renewed.first(), &entry.admitted) {
        return Err(invalid(
            path,
            at(&first.key),
            "administrators.renewed",
            ("a renewal of an entry nobody admitted", "an admitted entry"),
            format!("{:?}, who asks to be admitted", entry.name.value),
            "a person who asks renews nothing: an administrator admits them with `atomos admin \
             add`, and they renew their key from then",
        ));
    }
    for (index, renewal) in entry.renewed.iter().enumerate() {
        let previous = &keys.before[index];
        let next = keys.before.get(index + 1).unwrap_or(&keys.current);
        Signature::read(&renewal.signature.value)
            .and_then(|signature| next.is_renewal_of(&signature, previous))
            .map_err(|error| {
                invalid(
                    path,
                    at(&renewal.signature),
                    "administrators.renewed.signature",
                    (
                        "not the key before's signature renewing it to the next",
                        "the signature `atomos key rotate administrator` wrote",
                    ),
                    atomos_error::said(&error),
                    "a key is renewed by its holder with `atomos key rotate administrator`, \
                     signed by the key before; one whose renewal does not hold is admitted anew \
                     by another administrator",
                )
            })?;
    }
    Ok(())
}

/// Refused where `entry`'s rights and its admission disagree: an admitted
/// administrator holds a right or more, and a person who asks holds none,
/// as rights are what an admission grants.
fn granted(path: &str, entry: &Administrator) -> Result<(), Error> {
    match (&entry.admitted, entry.rights.first()) {
        (Some(admission), None) => Err(invalid(
            path,
            at(&admission.by),
            "administrators.rights",
            (
                "an administrator admitted to no right",
                "a right or more under `rights`",
            ),
            format!("{:?}", entry.name.value),
            "an admission grants rights: `atomos admin add --right` writes them and signs them; \
             one who should hold none is removed with `atomos admin remove`",
        )),
        (None, Some(first)) => Err(invalid(
            path,
            at(&first.right),
            "administrators.rights",
            (
                "rights of a person not admitted",
                "no rights before the admission",
            ),
            format!("{:?}, who asks to be admitted", entry.name.value),
            "rights are granted by an admission: an administrator who holds `full` grants them \
             with `atomos admin add --right`, and signs them",
        )),
        _ => Ok(()),
    }
}

/// Every admission in `list`, whose entries `read` are, checked: over the
/// entry as it was admitted, by the admitter's key as it is now -- or, for
/// the first administrator, by that entry's own, and for one the recovery
/// key admitted, by that key, with its use recorded.
fn admissions(
    path: &str,
    list: &[Administrator],
    read: &[Entry],
    recovery: Option<&super::recovery::Recovery>,
) -> Result<(), Error> {
    let mut founder: Option<&Spanned<String>> = None;
    for (entry, keys) in list.iter().zip(read) {
        let Some(admission) = &entry.admitted else {
            continue;
        };
        let record = keys.first();
        if admission.by.value == super::recovery::BY {
            super::recovery::admitted(
                path,
                recovery,
                (entry, record, &keys.appointment),
                admission,
            )?;
            continue;
        }
        let admitter = if admission.by.value == entry.name.value {
            Some((record, &keys.appointment))
        } else {
            read.iter()
                .find(|other| other.current.name == admission.by.value)
                .map(|other| (&other.current, &other.appointment))
        };
        let Some((admitter, appointed)) = admitter else {
            return Err(invalid(
                path,
                at(&admission.by),
                "administrators.admitted.by",
                ("nobody the list names", "an administrator of the list"),
                format!("{:?}", admission.by.value),
                "an administrator admits another with `atomos admin add`; one removed is \
                 replaced as the admitter by whoever removed them",
            ));
        };
        if admission.by.value == entry.name.value {
            if let Some(first) = founder {
                return Err(invalid(
                    path,
                    at(&admission.by),
                    "administrators.admitted.by",
                    (
                        "an administrator who admits themselves, beside the first",
                        "another administrator",
                    ),
                    format!(
                        "{:?}, where {:?} admitted themselves already",
                        admission.by.value, first.value
                    ),
                    "only the project's first administrator admits themselves; every other \
                     is admitted by one who is, with `atomos admin add`",
                ));
            }
            founder = Some(&entry.name);
        }
        if !appointed.rights.is_full() {
            return Err(invalid(
                path,
                at(&admission.by),
                "administrators.admitted.by",
                (
                    "an admission by an administrator who does not hold `full`",
                    "an administrator who holds `full`",
                ),
                format!("{:?}, for {:?}", admission.by.value, entry.name.value),
                "managing the administrators is `full`'s alone (decision 0096): the project's \
                 first administrator holds it, and an administrator who holds it admits every \
                 other with `atomos admin add`",
            ));
        }
        let signature = Signature::read(&admission.signature.value)
            .and_then(|signature| record.is_admitted(&signature, admitter, &keys.appointment))
            .map_err(|error| {
                invalid(
                    path,
                    at(&admission.signature),
                    "administrators.admitted.signature",
                    (
                        "not the admitter's signature over this entry",
                        "the signature `atomos admin add` wrote",
                    ),
                    atomos_error::said(&error),
                    "an entry changed after it was admitted is admitted again, by an \
                     administrator, with `atomos admin add`",
                )
            });
        signature?;
    }
    led_back(path, list, founder)
}

/// Refused where an admission of `list` leads back neither to `founder`,
/// the first administrator, nor to the recovery key: one whose admitter is
/// admitted by nobody, or only by another such, is admitted by nobody.
fn led_back(
    path: &str,
    list: &[Administrator],
    founder: Option<&Spanned<String>>,
) -> Result<(), Error> {
    // Each admission leads back to the first administrator, or to the
    // recovery key: one whose admitter is admitted by nobody, or only by
    // another such, is admitted by nobody.
    let mut admitted: Vec<&str> = founder.iter().map(|name| name.value.as_str()).collect();
    admitted.extend(
        list.iter()
            .filter(|entry| {
                entry
                    .admitted
                    .as_ref()
                    .is_some_and(|admission| admission.by.value == super::recovery::BY)
            })
            .map(|entry| entry.name.value.as_str()),
    );
    loop {
        let more: Vec<&str> = list
            .iter()
            .filter(|entry| !admitted.contains(&entry.name.value.as_str()))
            .filter(|entry| {
                entry
                    .admitted
                    .as_ref()
                    .is_some_and(|admission| admitted.contains(&admission.by.value.as_str()))
            })
            .map(|entry| entry.name.value.as_str())
            .collect();
        if more.is_empty() {
            break;
        }
        admitted.extend(more);
    }
    if let Some((entry, admission)) = list.iter().find_map(|entry| {
        let admission = entry.admitted.as_ref()?;
        (!admitted.contains(&entry.name.value.as_str())).then_some((entry, admission))
    }) {
        return Err(invalid(
            path,
            at(&admission.by),
            "administrators.admitted.by",
            (
                "an admitter whose own admission leads back to no first administrator",
                "an administrator admitted themselves",
            ),
            format!("{:?}, for {:?}", admission.by.value, entry.name.value),
            "an administrator admitted by the first, or by one they admitted, admits them \
             again with `atomos admin add`",
        ));
    }
    Ok(())
}

/// The administrators of `list` who are admitted, as atomos's record of them:
/// what signs, and what the vault is encrypted to. An entry not admitted is
/// none of them. Read from a list [`validate`] passed.
#[must_use]
pub fn admitted(path: &str, list: &[Administrator]) -> Vec<administrator::Administrator> {
    list.iter()
        .filter(|entry| entry.admitted.is_some())
        .filter_map(|entry| read(path, entry).ok())
        .collect()
}

/// The administrators of `list` who are admitted and hold `full`, as
/// atomos's record of them (decision 0096): whom the vault is encrypted to,
/// whose signature a new version of the project and a machine's update are
/// taken under, and who admits and removes the others. Read from a list
/// [`validate`] passed.
#[must_use]
pub fn owners(path: &str, list: &[Administrator]) -> Vec<administrator::Administrator> {
    list.iter()
        .filter(|entry| is_owner(entry))
        .filter_map(|entry| read(path, entry).ok())
        .collect()
}

/// The owners of `list` by every key it names for them, as atomos's records
/// of them: each owner's keys before, oldest first ([`renewed`]), then the
/// one it names now. Whose signature a publication the project keeps is
/// held to before a line of it is read (REQ-SIGN-219): one an owner signed
/// before renewing their key is theirs after, and one signed by an
/// administrator who is no owner now -- removed, or holding less than
/// `full` -- is nobody's the project vouches for. Read from a list
/// [`validate`] passed.
#[must_use]
pub fn signers(path: &str, list: &[Administrator]) -> Vec<administrator::Administrator> {
    list.iter()
        .filter(|entry| is_owner(entry))
        .flat_map(|entry| {
            let before = renewed(path, entry).unwrap_or_default();
            before.into_iter().chain(read(path, entry).ok())
        })
        .collect()
}

/// Whether `entry` is an owner: admitted, and granted `full` -- the one
/// test of an owner every reader of the list asks (decision 0096), the
/// count of them included (`crate::project::administration::owners`).
#[must_use]
pub fn is_owner(entry: &Administrator) -> bool {
    entry.admitted.is_some() && holds_full(entry)
}

/// Whether `entry` is granted `full`: what [`validate`] holds to be the
/// whole of its rights where it is.
#[must_use]
pub fn holds_full(entry: &Administrator) -> bool {
    entry
        .rights
        .iter()
        .any(|granted| granted.right.value == Right::Full.word())
}

/// An administrator of the project as one of its machines knows them
/// (decision 0096, amended 2026-12-23): their name, and -- where the
/// project's file says they are external -- where it says so, the line the
/// warning of it is raised at. What they hold on the machine, their key and
/// its days are no part of it: nothing at a machine reads them, and the
/// first that will -- the admission to the attested report read from afar
/// (roadmap M17.17) -- brings back what it reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Appointed {
    /// Their name in the project.
    pub name: String,
    /// Where `external: true` is written for them.
    pub external: Option<crate::error::Location>,
}

/// Every administrator of `list` who is admitted, as each machine of the
/// project knows them, in the list's order. Read from a list [`validate`]
/// passed.
#[must_use]
pub fn appointed(list: &[Administrator]) -> Vec<Appointed> {
    list.iter()
        .filter(|entry| entry.admitted.is_some())
        .map(|entry| Appointed {
            name: entry.name.value.clone(),
            external: entry
                .external
                .as_ref()
                .filter(|external| external.value)
                .map(at),
        })
        .collect()
}

/// Who the project's administrators are, as its vault keeps it
/// ([`Anchor`]): the first administrator's key -- the one who admitted
/// themselves -- the key of every admitted administrator who holds `full`,
/// every other admitted administrator's appointment by the key their
/// admission is over, and the recovery key with how many times it was
/// replaced, each by fingerprint, scopes read against `places`. Read from a
/// list [`validate`] passed: what the vault is held to wherever it is
/// opened, and what it is given wherever it is written -- so that an
/// administrator's `full`, or another's admission removed or narrowed, put
/// back by hand from an admission of before, differs from it.
///
/// [`Anchor`]: atomos_vault::project::Anchor
#[must_use]
pub fn anchor(
    path: &str,
    list: &[Administrator],
    places: Places<'_>,
    recovery: Option<&super::recovery::Recovery>,
) -> atomos_vault::project::Anchor {
    let admitted: Vec<(&Administrator, administrator::Administrator)> = list
        .iter()
        .filter(|entry| entry.admitted.is_some())
        .filter_map(|entry| Some((entry, read(path, entry).ok()?)))
        .collect();
    let (owners, others): (Vec<_>, Vec<_>) =
        admitted.iter().partition(|(entry, _)| holds_full(entry));
    atomos_vault::project::Anchor {
        founder: owners
            .iter()
            .find(|(entry, _)| {
                entry
                    .admitted
                    .as_ref()
                    .is_some_and(|admission| admission.by.value == entry.name.value)
            })
            .map(|(_, record)| record.key.fingerprint()),
        administrators: owners
            .iter()
            .map(|(_, record)| record.key.fingerprint())
            .collect(),
        appointed: others
            .iter()
            .filter_map(|(entry, record)| {
                let admitted = renewed(path, entry).ok()?.into_iter().next();
                let key = admitted
                    .map_or_else(|| record.key.fingerprint(), |first| first.key.fingerprint());
                Some((key, appointment(path, entry, places).ok()?.line()))
            })
            .collect(),
        recovery: recovery.and_then(|recovery| {
            let key = super::recovery::read(path, recovery).ok()?.key;
            Some((key.fingerprint(), recovery.rotated.len()))
        }),
    }
}

/// What every command that reads the project says of its administrators'
/// keys on `today` (Q-389): a key that expires within [`REMINDED`] days, and
/// one that expired and still renews itself, each a warning naming the
/// person and the day -- the holder of `own`, the key of the person at the
/// keyboard, told in a warning of their own, as theirs is the one to renew.
///
/// # Errors
///
/// [`Error`] at the `expires` of the first key past its [`GRACE`] too: it
/// signs nothing and renews nothing, and the vault is still encrypted to
/// it, so the project is not built until another administrator admits a new
/// key for its holder or removes them.
pub fn reminders(
    path: &str,
    list: &[Administrator],
    today: Day,
    own: Option<&PublicKey>,
) -> Result<Vec<Warning>, Error> {
    // No key of the list, held now or before, made on a day that has not
    // come: a renewal dated ahead would stretch a key past its year.
    for entry in list {
        let records = renewed(path, entry)?
            .into_iter()
            .zip(&entry.renewed)
            .map(|(record, renewal)| (record, &renewal.created, "administrators.renewed.created"));
        let current = (read(path, entry)?, &entry.created, "administrators.created");
        for (record, written, field) in records.chain([current]) {
            record.made_by(today).map_err(|error| {
                invalid(
                    path,
                    at(written),
                    field,
                    (
                        "a key made on a day that has not come",
                        "today or a day before",
                    ),
                    atomos_error::said(&error),
                    "a key is made on the day `atomos admin init` or `atomos key rotate \
                     administrator` runs; a day ahead is written by hand, and refused",
                )
            })?;
        }
    }
    let mut said = Vec::new();
    for entry in list.iter().filter(|entry| entry.admitted.is_some()) {
        let record = read(path, entry)?;
        let name = &record.name;
        let yours = own == Some(&record.key);
        let until = record.expires.days_later(GRACE);
        if until <= today {
            return Err(invalid(
                path,
                at(&entry.expires),
                "administrators.expires",
                (
                    "a key that has expired, and past the days it renews itself on",
                    "a day after today, for an administrator's key",
                ),
                format!(
                    "{} for {name}{}, which renewed itself until the day before {until}, and \
                     today is {today}",
                    record.expires,
                    if yours { ", your own key" } else { "" },
                ),
                &format!(
                    "another administrator admits a new key for {name} -- `atomos admin remove \
                     {name}`, then {name} asks with `atomos admin init {name}` and is admitted \
                     with `atomos admin add {name}` -- or the recovery key does, with `atomos \
                     admin add --recovery`"
                ),
            ));
        }
        let left = record.expires.number() - today.number();
        let when = match left {
            1 => "tomorrow".to_owned(),
            days => format!("in {days} days"),
        };
        let warning = match (left <= 0, yours) {
            (true, true) => Warning::new(
                &warnings::OWN_ADMINISTRATOR_KEY_EXPIRING,
                format!(
                    "YOUR administrator key, {name}'s here, expired on {}: it signs nothing \
                     new. Renew it now with `atomos key rotate administrator`, which it signs \
                     until the day before {until}; after that another administrator has to \
                     admit a new key for you",
                    record.expires
                ),
            ),
            (true, false) => Warning::new(
                &warnings::ADMINISTRATOR_KEY_EXPIRED,
                format!(
                    "{name}'s key expired on {}, and signs nothing new: {name} renews it with \
                     `atomos key rotate administrator` until the day before {until}, after \
                     which another administrator admits a new key for them",
                    record.expires
                ),
            ),
            (false, _) if left > REMINDED => continue,
            (false, true) => Warning::new(
                &warnings::OWN_ADMINISTRATOR_KEY_EXPIRING,
                format!(
                    "YOUR administrator key, {name}'s here, expires on {} -- {when}: renew it \
                     with `atomos key rotate administrator` before then, or it signs nothing \
                     from that day",
                    record.expires
                ),
            ),
            (false, false) => Warning::new(
                &warnings::ADMINISTRATOR_KEY_EXPIRING,
                format!(
                    "{name}'s key expires on {} -- {when}: {name} renews it with `atomos key \
                     rotate administrator` before then",
                    record.expires
                ),
            ),
        };
        said.push(warning.at("administrators.expires", at(&entry.expires)));
    }
    Ok(said)
}

#[cfg(test)]
mod tests {
    use atomos_vault::administrator::rights::Grants;
    use atomos_vault::administrator::{self, Appointment, PrivateKey};

    use super::{Places, Seeded, admitted, reminders, renewed, seeded, validate};
    use crate::project::{Project, read};

    /// The project's places in [`project`]: its one machine and its site.
    const PLACES: Places<'static> = Places {
        machines: &["gw"],
        sites: &["office"],
    };

    /// What an owner's entry writes of their rights.
    const FULL: &str = "    rights:\n      - right: full\n";

    /// A key, and its entry admitted by `by` with `admitter`'s key.
    struct Person {
        key: PrivateKey,
        name: &'static str,
    }

    impl Person {
        fn new(name: &'static str) -> Self {
            Self {
                key: PrivateKey::generate().expect("a key"),
                name,
            }
        }

        /// Their appointment as the project's owner, at their own mail.
        fn owner(&self) -> Appointment {
            Appointment {
                mail: format!("{}@example.org", self.name),
                external: false,
                rights: Grants::full(),
            }
        }

        fn record(&self, created: &str, expires: &str) -> administrator::Administrator {
            administrator::Administrator {
                name: self.name.to_owned(),
                key: self.key.public().expect("public"),
                created: created.parse().expect("a day"),
                expires: expires.parse().expect("a day"),
            }
        }

        /// The entry of `after`'s key and `days`, renewed from this key's of
        /// `before` days, admitted by `by` over this key's entry.
        fn renewed_to(
            &self,
            after: &Self,
            by: &Self,
            (before, days): ((&str, &str), (&str, &str)),
        ) -> String {
            let renewal = after
                .record(days.0, days.1)
                .renewed_with(&self.key)
                .expect("signed")
                .to_string();
            let admission = self
                .record(before.0, before.1)
                .admitted_by(&by.key, &self.owner())
                .expect("signed")
                .to_string();
            format!(
                "  - name: {}\n    mail: {}@example.org\n    key: {}\n    created: {}\n    \
                 expires: {}\n{FULL}    admitted:\n      by: {}\n      signature: |\n{}\n    \
                 renewed:\n      - key: {}\n        created: {}\n        expires: {}\n        \
                 signature: |\n{}\n",
                after.name,
                after.name,
                after.key.public().expect("public"),
                days.0,
                days.1,
                by.name,
                indented(&admission, 8),
                self.key.public().expect("public"),
                before.0,
                before.1,
                indented(&renewal, 10),
            )
        }

        /// The entry, admitted by `by` as an owner where there is one.
        fn entry(&self, by: Option<&Self>, days: (&str, &str)) -> String {
            self.appointed(by, days, (FULL, &self.owner()))
        }

        /// The entry, admitted by `by` where there is one to `appointment`,
        /// whose `rights` and fields after `mail` are `written`.
        fn appointed(
            &self,
            by: Option<&Self>,
            (created, expires): (&str, &str),
            (written, appointment): (&str, &Appointment),
        ) -> String {
            let record = self.record(created, expires);
            let entry = format!(
                "  - name: {}\n    mail: {}\n    key: {}\n    created: {created}\n    expires: \
                 {expires}\n",
                self.name, appointment.mail, record.key
            );
            let Some(by) = by else {
                return entry;
            };
            let signature = record
                .admitted_by(&by.key, appointment)
                .expect("signed")
                .to_string();
            format!(
                "{entry}{written}    admitted:\n      by: {}\n      signature: |\n{}\n",
                by.name,
                signature
                    .lines()
                    .map(|line| format!("        {line}"))
                    .collect::<Vec<_>>()
                    .join("\n")
            )
        }
    }

    const YEAR: (&str, &str) = ("2026-12-12", "2027-12-12");

    /// The year after [`YEAR`], renewed a few days before it ended.
    const NEXT: (&str, &str) = ("2027-12-01", "2028-12-01");

    /// `text`, each line indented by `spaces`.
    fn indented(text: &str, spaces: usize) -> String {
        text.lines()
            .map(|line| format!("{}{line}", " ".repeat(spaces)))
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn project(entries: &[String]) -> Result<Project, crate::error::Error> {
        read(
            "atomos.project.yaml",
            &format!(
                "name: office\nsites:\n  - name: office\n    timezone: Europe/Berlin\nmachines:\n  \
                 - name: gw\n    instances: one\nadministrators:\n{}",
                entries.concat()
            ),
        )
    }

    fn refused(entries: &[String]) -> String {
        project(entries).expect_err("refused").to_string()
    }

    #[test]
    fn the_first_administrator_admits_themselves_and_admits_the_next() {
        let nick = Person::new("nick");
        let anna = Person::new("anna");
        let read = project(&[
            nick.entry(Some(&nick), YEAR),
            anna.entry(Some(&nick), ("2026-12-13", "2027-12-13")),
        ])
        .expect("it reads");
        let records = admitted("atomos.project.yaml", &read.administrators);
        assert_eq!(
            records
                .iter()
                .map(|record| record.name.as_str())
                .collect::<Vec<_>>(),
            ["nick", "anna"]
        );
        assert_eq!(records[1], anna.record("2026-12-13", "2027-12-13"));
        validate("atomos.project.yaml", &read.administrators, None, PLACES).expect("valid");
    }

    #[test]
    fn a_person_not_admitted_yet_is_listed_and_no_administrator() {
        let nick = Person::new("nick");
        let anna = Person::new("anna");
        let read =
            project(&[nick.entry(Some(&nick), YEAR), anna.entry(None, YEAR)]).expect("it reads");
        assert_eq!(read.administrators.len(), 2);
        assert_eq!(
            admitted("atomos.project.yaml", &read.administrators).len(),
            1
        );
    }

    /// The keys of a new seed.
    fn seeded_anew() -> Seeded {
        atomos_vault::administrator::seed::Seed::generate()
            .expect("a seed")
            .identity()
            .and_then(|identity| identity.public())
            .expect("its keys")
    }

    /// The lines of `seeded` in an entry, with `proof`.
    fn seeded_lines(seeded: &Seeded, proof: &str) -> String {
        let [signing, recipient, login] = seeded.written();
        format!(
            "    signing: {signing}\n    recipient: {recipient}\n    login: {login}\n    proof: \
             |\n{}\n",
            indented(proof, 6)
        )
    }

    /// Verifies: REQ-VAULT-207, decision 0452. Technique: partition. Oracle:
    /// specification -- an entry names the keys of its seed three together
    /// with its key's proof, or none: read back as the keys written; one
    /// alone, one that is no key of its kind, a proof missing, by another
    /// key or over other keys -- a login swapped after the proof was made --
    /// refused at its field.
    #[test]
    fn the_keys_of_a_seed_are_named_together_with_the_entry_s_proof_or_none() {
        let nick = Person::new("nick");
        let public = seeded_anew();
        let [signing, recipient, login] = public.written();
        let record = nick.record(YEAR.0, YEAR.1);
        let proof = record
            .seeded_by(&nick.key, &public)
            .expect("vouched")
            .to_string();
        let lines = seeded_lines(&public, &proof);
        let entry = |lines: &str| format!("{}{lines}", nick.entry(None, YEAR));
        let read = project(&[entry(&lines)]).expect("it reads");
        assert_eq!(
            seeded("atomos.project.yaml", &read.administrators[0]).expect("they read"),
            Some(public.clone())
        );
        let read = project(&[entry("")]).expect("it reads");
        assert_eq!(
            seeded("atomos.project.yaml", &read.administrators[0]).expect("none"),
            None
        );
        let said = refused(&[entry(&format!("    login: {login}\n"))]);
        assert!(
            said.contains("administrators.login") && said.contains("without the others"),
            "{said}"
        );
        let unproven = lines[..lines.find("    proof:").expect("a proof")].to_owned();
        let said = refused(&[entry(&unproven)]);
        assert!(
            said.contains("administrators.signing") && said.contains("without the others"),
            "{said}"
        );
        // Each key that is no key of its kind, refused at its own field.
        for (field, written) in [
            ("signing", lines.replace(&signing, &recipient)),
            ("recipient", lines.replace(&recipient, &signing)),
            ("login", lines.replace(&login, &format!("{login}="))),
        ] {
            let said = refused(&[entry(&written)]);
            assert!(
                said.contains(&format!("administrators.{field}"))
                    && said.contains("not the key its name says"),
                "{field}: {said}"
            );
        }

        // Another seed's login in place of the one the proof is over: the
        // swap between `admin init` and `admin add`.
        let [_, _, other_login] = seeded_anew().written();
        let said = refused(&[entry(&lines.replace(&login, &other_login))]);
        assert!(
            said.contains("administrators.proof")
                && said.contains("not the entry's key vouching for the keys beside it"),
            "{said}"
        );
        // The swap with a proof of its own, by a key not the entry's.
        let swapped = Seeded::read([&signing, &recipient, &other_login]).expect("keys");
        assert!(
            record
                .seeded_by(&Person::new("mallory").key, &swapped)
                .is_err(),
            "only the entry's key vouches"
        );
        let forged = atomos_vault::administrator::Signature::made(
            &Person::new("mallory").key,
            atomos_vault::administrator::SEEDED,
            &record.seeding(&swapped),
        )
        .expect("signed")
        .to_string();
        let said = refused(&[entry(&seeded_lines(&swapped, &forged))]);
        assert!(
            said.contains("administrators.proof") && said.contains("which no administrator"),
            "{said}"
        );
    }

    #[test]
    fn a_duplicate_a_malformed_and_a_backwards_entry_are_refused_at_their_field() {
        let nick = Person::new("nick");
        let said = refused(&[nick.entry(Some(&nick), YEAR), nick.entry(None, YEAR)]);
        assert!(
            said.contains("administrators.name") && said.contains("twice"),
            "{said}"
        );

        let again = nick
            .entry(None, YEAR)
            .replace("name: nick", "name: anna")
            .replace("mail: nick@", "mail: anna@");
        let said = refused(&[nick.entry(Some(&nick), YEAR), again]);
        assert!(
            said.contains("administrators.key") && said.contains("the same key twice"),
            "{said}"
        );

        let malformed = nick.entry(None, YEAR).replace("ssh-ed25519 ", "ssh-rsa ");
        let said = refused(&[malformed]);
        assert!(
            said.contains("administrators.key") && said.contains("Ed25519"),
            "{said}"
        );

        let said = refused(&[nick
            .entry(None, YEAR)
            .replace("created: 2026-12-12", "created: 2026-02-30")]);
        assert!(
            said.contains("administrators.created") && said.contains("not a date"),
            "{said}"
        );
        let said = refused(&[nick
            .entry(None, YEAR)
            .replace("expires: 2027-12-12", "expires: soon")]);
        assert!(
            said.contains("administrators.expires") && said.contains("not a date"),
            "{said}"
        );
        let said = refused(&[nick
            .entry(None, YEAR)
            .replace("expires: 2027-12-12", "expires: 2026-12-12")]);
        assert!(
            said.contains("administrators.expires") && said.contains("before it was made"),
            "{said}"
        );
        // The vault's days of a key (`bounded`), each said by its own
        // refusal: an expiry before the day it was made, and one past a
        // year from it.
        let said = refused(&[nick
            .entry(None, YEAR)
            .replace("expires: 2027-12-12", "expires: 2026-12-11")]);
        assert!(
            said.contains("administrators.expires")
                && said.contains("a key that expires before it was made")
                && said.contains("2026-12-11, and it was made 2026-12-12"),
            "{said}"
        );
        let said = refused(&[nick
            .entry(None, YEAR)
            .replace("expires: 2027-12-12", "expires: 2027-12-13")]);
        assert!(
            said.contains("administrators.expires")
                && said.contains("a key good for longer than a year")
                && !said.contains("before it was made"),
            "{said}"
        );

        let said = refused(&[nick.entry(None, YEAR).replace("name: nick", "name: Nick!")]);
        assert!(said.contains("administrators.name"), "{said}");
    }

    #[test]
    fn an_admission_nobody_could_have_made_is_refused_at_its_field() {
        let nick = Person::new("nick");
        let anna = Person::new("anna");
        let eve = Person::new("eve");

        // By somebody the list does not name.
        let said = refused(&[nick.entry(Some(&nick), YEAR), anna.entry(Some(&eve), YEAR)]);
        assert!(
            said.contains("administrators.admitted.by") && said.contains("\"eve\""),
            "{said}"
        );

        // Signed by another key than the admitter's.
        let forged = anna.entry(Some(&eve), YEAR).replace("by: eve", "by: nick");
        let said = refused(&[nick.entry(Some(&nick), YEAR), forged]);
        assert!(said.contains("administrators.admitted.signature"), "{said}");

        // An entry changed after its admission.
        let changed = anna
            .entry(Some(&nick), YEAR)
            .replace("expires: 2027-12-12", "expires: 2027-06-12");
        let said = refused(&[nick.entry(Some(&nick), YEAR), changed]);
        assert!(said.contains("administrators.admitted.signature"), "{said}");

        // A signature that is none.
        let none = anna
            .entry(Some(&nick), YEAR)
            .replace("BEGIN SSH SIGNATURE", "BEGIN NOTHING");
        let said = refused(&[nick.entry(Some(&nick), YEAR), none]);
        assert!(said.contains("administrators.admitted.signature"), "{said}");

        // Two who admit themselves.
        let said = refused(&[nick.entry(Some(&nick), YEAR), anna.entry(Some(&anna), YEAR)]);
        assert!(said.contains("beside the first"), "{said}");

        // Two who admit each other, and nobody leads back to the first.
        let said = refused(&[anna.entry(Some(&eve), YEAR), eve.entry(Some(&anna), YEAR)]);
        assert!(
            said.contains("leads back to no first administrator"),
            "{said}"
        );
    }

    #[test]
    fn a_key_expiring_within_a_month_is_said_with_its_holder_and_its_day() {
        let nick = Person::new("nick");
        let anna = Person::new("anna");
        let read = project(&[
            nick.entry(Some(&nick), YEAR),
            anna.entry(None, ("2020-01-01", "2021-01-01")),
        ])
        .expect("it reads");
        let on = |day: &str, own: bool| {
            let own = own.then(|| nick.key.public().expect("public"));
            reminders(
                "atomos.project.yaml",
                &read.administrators,
                day.parse().expect("a day"),
                own.as_ref(),
            )
        };
        let said = |day: &str, own: bool| {
            on(day, own)
                .expect("not refused")
                .iter()
                .map(|warning| format!("{}: {}", warning.id(), warning.text))
                .collect::<Vec<_>>()
        };
        // A month and a day before, nothing; a month before, a warning --
        // anna asks, and her key long past its day is nobody's concern yet.
        assert_eq!(said("2027-11-11", false), Vec::<String>::new());
        let month = said("2027-11-12", false);
        assert_eq!(month.len(), 1, "{month:?}");
        assert!(
            month[0].starts_with(
                "administrator-key-expiring: nick's key expires on 2027-12-12 \
                                  -- in 30 days"
            ),
            "{month:?}"
        );
        let warned = on("2027-11-12", false).expect("not refused");
        assert_eq!(
            warned[0].at.as_ref().map(|(field, _)| field.as_str()),
            Some("administrators.expires")
        );
        assert!(said("2027-12-11", false)[0].contains("tomorrow"));
        // One's own key is said to its holder, more strongly.
        let own = said("2027-11-12", true);
        assert!(
            own[0].starts_with("own-administrator-key-expiring: YOUR administrator key, nick's")
                && own[0].contains("atomos key rotate administrator"),
            "{own:?}"
        );
        // Expired, it renews itself for a month.
        let expired = said("2027-12-12", false);
        assert!(
            expired[0].starts_with("administrator-key-expired: nick's key expired on 2027-12-12")
                && expired[0].contains("until the day before 2028-01-11"),
            "{expired:?}"
        );
        let own = said("2028-01-10", true);
        assert!(
            own[0].starts_with("own-administrator-key-expiring: YOUR")
                && own[0].contains("expired on 2027-12-12"),
            "{own:?}"
        );
        // Past that, the project is refused until another acts.
        let refused = on("2028-01-11", false).expect_err("refused").to_string();
        assert!(
            refused.contains("administrators.expires")
                && refused.contains("2027-12-12 for nick")
                && refused.contains("atomos admin remove nick"),
            "{refused}"
        );
        let refused = on("2028-01-11", true).expect_err("refused").to_string();
        assert!(refused.contains("your own key"), "{refused}");
    }

    #[test]
    fn a_key_renewed_by_the_key_before_is_the_administrator_s_and_the_chain_holds() {
        let nick = Person::new("nick");
        let renewed_nick = Person::new("nick");
        let anna = Person::new("anna");
        let renewed_anna = Person::new("anna");
        // The first renews her own; anna, admitted by her, renews hers too.
        let read = project(&[
            nick.renewed_to(&renewed_nick, &nick, (YEAR, NEXT)),
            anna.renewed_to(&renewed_anna, &renewed_nick, (YEAR, NEXT)),
        ])
        .expect("it reads");
        let records = admitted("atomos.project.yaml", &read.administrators);
        assert_eq!(records[0], renewed_nick.record(NEXT.0, NEXT.1));
        assert_eq!(records[1], renewed_anna.record(NEXT.0, NEXT.1));
        assert_eq!(
            renewed("atomos.project.yaml", &read.administrators[1]).expect("read"),
            [anna.record(YEAR.0, YEAR.1)]
        );

        // Renewed twice: each key signs the next.
        let third = Person::new("nick");
        let twice = renewed_nick
            .renewed_to(&third, &nick, (NEXT, ("2028-11-20", "2029-11-20")))
            .replace(
                "    renewed:\n",
                &format!(
                    "    renewed:\n      - key: {}\n        created: 2026-12-12\n        \
                     expires: 2027-12-12\n        signature: |\n{}\n",
                    nick.key.public().expect("public"),
                    indented(
                        &renewed_nick
                            .record(NEXT.0, NEXT.1)
                            .renewed_with(&nick.key)
                            .expect("signed")
                            .to_string(),
                        10
                    )
                ),
            );
        // The admission is over the first key's entry, by that key itself.
        let first = nick
            .record(YEAR.0, YEAR.1)
            .admitted_by(&nick.key, &nick.owner())
            .expect("signed")
            .to_string();
        let admitted_line = twice.find("      signature: |\n").expect("an admission");
        let after = twice[admitted_line..]
            .find("    renewed:")
            .expect("renewed")
            + admitted_line;
        let twice = format!(
            "{}      signature: |\n{}\n{}",
            &twice[..admitted_line],
            indented(&first, 8),
            &twice[after..]
        );
        project(&[twice]).expect("a chain of two renewals reads");
    }

    #[test]
    fn a_forged_renewal_is_refused_at_its_field() {
        let nick = Person::new("nick");
        let renewed_nick = Person::new("nick");
        let eve = Person::new("nick");
        let anna = Person::new("anna");
        let good = nick.renewed_to(&renewed_nick, &nick, (YEAR, NEXT));

        // Signed by a key that is not the key before.
        let renewal = renewed_nick
            .record(NEXT.0, NEXT.1)
            .renewed_with(&nick.key)
            .expect("signed")
            .to_string();
        let by_eve = renewed_nick
            .record(NEXT.0, NEXT.1)
            .renewed_with(&eve.key)
            .expect("signed")
            .to_string();
        let said = refused(&[good.replace(&indented(&renewal, 10), &indented(&by_eve, 10))]);
        assert!(
            said.contains("administrators.renewed.signature")
                && said.contains("which no administrator of the project holds"),
            "{said}"
        );

        // The key before swapped for eve's, who signed the renewal: the
        // admission by nick is over another key.
        let swapped = eve.renewed_to(&renewed_nick, &nick, (YEAR, NEXT));
        let said = refused(&[swapped]);
        assert!(said.contains("administrators.admitted.signature"), "{said}");

        // The next key's days changed after it was signed, within a year.
        let changed = good.replace("created: 2027-12-01", "created: 2027-12-05");
        let said = refused(&[changed]);
        assert!(said.contains("administrators.renewed.signature"), "{said}");
        // Stretched past a year: refused at the day, whoever signed it.
        let stretched = good.replace("expires: 2028-12-01", "expires: 2030-12-01");
        let said = refused(&[stretched]);
        assert!(
            said.contains("administrators.expires") && said.contains("a year at most"),
            "{said}"
        );

        // Renewed after the month past its day: lapsed.
        let late = nick.renewed_to(&renewed_nick, &nick, (YEAR, ("2028-01-11", "2029-01-11")));
        let said = refused(&[late]);
        assert!(
            said.contains("administrators.renewed.signature") && said.contains("recovery key"),
            "{said}"
        );
        // Within it, and so not refused.
        project(&[nick.renewed_to(&renewed_nick, &nick, (YEAR, ("2028-01-10", "2029-01-10")))])
            .expect("within the grace");

        // Signed with the admission's namespace instead of the renewal's.
        let admission = renewed_nick
            .record(NEXT.0, NEXT.1)
            .admitted_by(&nick.key, &nick.owner())
            .expect("signed")
            .to_string();
        let replayed = good.replace(&indented(&renewal, 10), &indented(&admission, 10));
        let said = refused(&[replayed]);
        assert!(
            said.contains("administrators.renewed.signature") && said.contains("made for"),
            "{said}"
        );

        // Another administrator's key renews nobody's but their own: anna's
        // key as the key before nick's.
        let ada = Person::new("ada");
        let anna_listed = anna.entry(Some(&ada), YEAR);
        let across = anna.renewed_to(&renewed_nick, &ada, (YEAR, NEXT));
        let said = refused(&[ada.entry(Some(&ada), YEAR), anna_listed, across]);
        assert!(
            said.contains("administrators.renewed.key")
                && said.contains("which anna's entry names already"),
            "{said}"
        );

        // A renewal of an entry nobody admitted.
        let (admitted_at, renewed_at) = (
            good.find("    rights:\n").expect("an admission's rights"),
            good.find("    renewed:\n").expect("a renewal"),
        );
        let unadmitted = format!("{}{}", &good[..admitted_at], &good[renewed_at..]);
        let said = refused(&[ada.entry(Some(&ada), YEAR), unadmitted]);
        assert!(
            said.contains("administrators.renewed") && said.contains("nobody admitted"),
            "{said}"
        );

        // A key held before, held again by another.
        let reused = nick
            .entry(None, YEAR)
            .replace("name: nick", "name: bert")
            .replace("mail: nick@", "mail: bert@");
        let said = refused(&[good, reused]);
        assert!(
            said.contains("administrators.key")
                && said.contains("which nick's entry names already"),
            "{said}"
        );
    }

    #[test]
    fn a_renewed_key_that_is_none_or_has_no_day_is_refused_at_its_field() {
        let nick = Person::new("nick");
        let renewed_nick = Person::new("nick");
        let good = nick.renewed_to(&renewed_nick, &nick, (YEAR, NEXT));
        let key = nick.key.public().expect("public").to_string();
        for (from, to, field) in [
            (
                format!("- key: {key}"),
                "- key: ssh-rsa AAAA".to_owned(),
                "administrators.renewed.key",
            ),
            (
                "        created: 2026-12-12".to_owned(),
                "        created: 2026-02-30".to_owned(),
                "administrators.renewed.created",
            ),
            (
                "        expires: 2027-12-12".to_owned(),
                "        expires: 2026-01-01".to_owned(),
                "administrators.renewed.expires",
            ),
        ] {
            let said = refused(&[good.replace(&from, &to)]);
            assert!(said.contains(field), "{field}: {said}");
        }
    }

    /// The entry of the last of `keys`, each a key of `name` with its days,
    /// renewed from each before it, the first admitting itself.
    fn chained(name: &'static str, keys: &[(&PrivateKey, (&str, &str))]) -> String {
        use std::fmt::Write as _;

        let record = |(key, (created, expires)): &(&PrivateKey, (&str, &str))| {
            administrator::Administrator {
                name: name.to_owned(),
                key: key.public().expect("public"),
                created: created.parse().expect("a day"),
                expires: expires.parse().expect("a day"),
            }
        };
        let records: Vec<_> = keys.iter().map(record).collect();
        let last = records.last().expect("a key");
        let owner = Appointment {
            mail: format!("{name}@example.org"),
            external: false,
            rights: Grants::full(),
        };
        let admission = records[0]
            .admitted_by(keys[0].0, &owner)
            .expect("signed")
            .to_string();
        let mut entry = format!(
            "  - name: {name}\n    mail: {name}@example.org\n    key: {}\n    created: {}\n    \
             expires: {}\n{FULL}    admitted:\n      by: {name}\n      signature: |\n{}\n    \
             renewed:\n",
            last.key,
            last.created,
            last.expires,
            indented(&admission, 8)
        );
        for (index, before) in records[..records.len() - 1].iter().enumerate() {
            let renewal = records[index + 1]
                .renewed_with(keys[index].0)
                .expect("signed")
                .to_string();
            write!(
                entry,
                "      - key: {}\n        created: {}\n        expires: {}\n        signature: \
                 |\n{}\n",
                before.key,
                before.created,
                before.expires,
                indented(&renewal, 10)
            )
            .expect("written to a string");
        }
        entry
    }

    #[test]
    fn a_key_made_on_a_day_to_come_is_refused_wherever_it_is_listed() {
        let nick = Person::new("nick");
        let renewed_nick = Person::new("nick");
        let read =
            project(&[nick.renewed_to(&renewed_nick, &nick, (YEAR, NEXT))]).expect("it reads");
        let on = |day: &str| {
            reminders(
                "atomos.project.yaml",
                &read.administrators,
                day.parse().expect("a day"),
                None,
            )
            .map(|_| ())
            .map_err(|error| atomos_error::said(&error))
        };
        on("2027-12-01").expect("made today");
        let why = on("2027-11-30").expect_err("the key made tomorrow");
        assert!(
            why.contains("administrators.created") && why.contains("a day that has not come"),
            "{why}"
        );
        let why = on("2026-12-11").expect_err("the key before, made tomorrow too");
        assert!(why.contains("administrators.renewed.created"), "{why}");
    }

    #[test]
    fn a_backdated_chain_is_held_to_a_year_a_link_and_to_today() {
        let keys: Vec<PrivateKey> = (0..3)
            .map(|_| PrivateKey::generate().expect("a key"))
            .collect();
        let old = ("2020-01-01", "2021-01-01");
        // A key long expired, renewed into its month of grace and stretched to
        // today in one step: refused at the stretched day.
        let stretched = chained(
            "nick",
            &[(&keys[0], old), (&keys[1], ("2021-01-20", "2026-12-12"))],
        );
        let said = refused(&[stretched]);
        assert!(
            said.contains("administrators.expires") && said.contains("a year at most"),
            "{said}"
        );
        // Stepped a year at a time instead, each link within the grace of the
        // one before: it reads -- the residual risk the administrators' page
        // names, bounded by the rules here and closed by a Management
        // Server's clock (M9.21) -- and any link dated ahead of today is
        // refused where the project is used.
        let stepped = chained(
            "nick",
            &[
                (&keys[0], old),
                (&keys[1], ("2021-01-20", "2022-01-20")),
                (&keys[2], ("2022-02-10", "2023-02-10")),
            ],
        );
        let read = project(&[stepped]).expect("each link a year, within the grace");
        let said = reminders(
            "atomos.project.yaml",
            &read.administrators,
            "2022-02-09".parse().expect("a day"),
            None,
        )
        .expect_err("dated ahead")
        .to_string();
        assert!(said.contains("a day that has not come"), "{said}");
        // A link that leaps past the grace of the one before, to reach today
        // sooner: refused.
        let leaping = chained(
            "nick",
            &[(&keys[0], old), (&keys[1], ("2021-03-01", "2022-03-01"))],
        );
        let said = refused(&[leaping]);
        assert!(said.contains("administrators.renewed.signature"), "{said}");
    }

    #[test]
    fn a_key_renewed_twice_or_a_link_rewritten_is_refused_naming_both_places() {
        let first = PrivateKey::generate().expect("a key");
        let (one, other) = (
            PrivateKey::generate().expect("a key"),
            PrivateKey::generate().expect("a key"),
        );
        // A fork: the same key renewed to two successors, each signed.
        let ada = Person::new("ada");
        let mut fork = chained("nick", &[(&first, YEAR), (&one, NEXT)]);
        fork.push_str(
            &chained("bert", &[(&first, YEAR), (&other, NEXT)])
                .replace("      by: bert\n", "      by: ada\n"),
        );
        let said = refused(&[ada.entry(Some(&ada), YEAR), fork]);
        assert!(
            said.contains("administrators.renewed.key")
                && said.contains("the same key twice")
                && said.contains("which nick's entry names already, at line"),
            "{said}"
        );

        // A link rewritten: the middle key of a chain swapped for another's,
        // its signatures left as they were.
        let third = PrivateKey::generate().expect("a key");
        let chain = chained(
            "nick",
            &[
                (&first, YEAR),
                (&one, NEXT),
                (&third, ("2028-11-20", "2029-11-20")),
            ],
        );
        let rewritten = chain.replace(
            &one.public().expect("public").to_string(),
            &other.public().expect("public").to_string(),
        );
        assert_ne!(rewritten, chain);
        let said = refused(&[rewritten]);
        assert!(said.contains("administrators.renewed.signature"), "{said}");
        project(&[chain]).expect("the chain as it was signed reads");
    }

    /// A helpdesk person's appointment: diagnostics everywhere and lock at
    /// the site, external where `external`.
    fn helpdesk(name: &str, external: bool) -> (String, Appointment) {
        use atomos_vault::administrator::rights::{Grant, Right, Scope};
        let written = format!(
            "{}    rights:\n      - right: lock\n        sites: [office]\n      - right: \
             diagnostics\n",
            if external { "    external: true\n" } else { "" }
        );
        let appointment = Appointment {
            mail: format!("{name}@example.org"),
            external,
            rights: Grants::new(vec![
                Grant {
                    right: Right::Diagnostics,
                    scope: Scope::Project,
                },
                Grant {
                    right: Right::Lock,
                    scope: Scope::Sites(["office".to_owned()].into()),
                },
            ])
            .expect("grants"),
        };
        (written, appointment)
    }

    /// Verifies: REQ-SIGN-219. Technique: partition. Oracle: specification.
    /// The signers of what the project keeps are its owners by every key its
    /// file names for them: an owner's renewed key and the key before it, never
    /// an administrator who holds less than `full`, nor one who only asks.
    #[test]
    fn the_signers_are_the_owners_by_every_key_their_entries_name() {
        let nick = Person::new("nick");
        let renewed_nick = Person::new("nick");
        let anna = Person::new("anna");
        let carl = Person::new("carl");
        let (written, appointment) = helpdesk("anna", false);
        let read = project(&[
            nick.renewed_to(&renewed_nick, &nick, (YEAR, NEXT)),
            anna.appointed(Some(&renewed_nick), YEAR, (&written, &appointment)),
            carl.entry(None, YEAR),
        ])
        .expect("it reads");
        assert_eq!(
            super::signers("atomos.project.yaml", &read.administrators),
            [
                nick.record(YEAR.0, YEAR.1),
                renewed_nick.record(NEXT.0, NEXT.1)
            ]
        );
    }

    #[test]
    fn an_owner_admits_another_to_scoped_rights_and_each_machine_knows_them_by_name() {
        let nick = Person::new("nick");
        let anna = Person::new("anna");
        let (written, appointment) = helpdesk("anna", true);
        let read = project(&[
            nick.entry(Some(&nick), YEAR),
            anna.appointed(Some(&nick), YEAR, (&written, &appointment)),
        ])
        .expect("it reads");
        let path = "atomos.project.yaml";
        let owners = super::owners(path, &read.administrators);
        assert_eq!(
            owners
                .iter()
                .map(|owner| owner.name.as_str())
                .collect::<Vec<_>>(),
            ["nick"]
        );
        assert_eq!(admitted(path, &read.administrators).len(), 2);
        assert!(super::holds_full(&read.administrators[0]));
        assert!(!super::holds_full(&read.administrators[1]));
        assert_eq!(
            super::appointment(path, &read.administrators[1], PLACES).expect("appointed"),
            appointment
        );
        // Each machine knows them by name, and where anna is said to be
        // external -- what it holds of them, and no more (decision 0096,
        // amended 2026-12-23): her rights are the list's, asked of it where
        // an act uses one.
        let external = read.administrators[1]
            .external
            .as_ref()
            .map(super::at)
            .expect("anna is external");
        assert_eq!(
            super::appointed(&read.administrators),
            [
                super::Appointed {
                    name: "nick".to_owned(),
                    external: None,
                },
                super::Appointed {
                    name: "anna".to_owned(),
                    external: Some(external),
                },
            ]
        );
        // A person who asks is known to no machine.
        let asking =
            project(&[nick.entry(Some(&nick), YEAR), anna.entry(None, YEAR)]).expect("it reads");
        assert_eq!(
            super::appointed(&asking.administrators),
            [super::Appointed {
                name: "nick".to_owned(),
                external: None,
            }]
        );
    }

    #[test]
    fn a_right_held_on_a_router_pair_is_held_on_both_its_members() {
        // Decision 0128: the project names the pair, and both members are it.
        use atomos_vault::administrator::rights::{Grant, Place, Right, Scope};

        let nick = Person::new("nick");
        let anna = Person::new("anna");
        let written = "    rights:\n      - right: rollout\n        machines: [gw]\n";
        let appointment = Appointment {
            mail: "anna@example.org".to_owned(),
            external: false,
            rights: Grants::new(vec![Grant {
                right: Right::Rollout,
                scope: Scope::Machines(["gw".to_owned()].into()),
            }])
            .expect("grants"),
        };
        let path = "atomos.project.yaml";
        let read = read(
            path,
            &format!(
                "name: office\nsites:\n  - name: office\n    timezone: Europe/Berlin\nmachines:\n  \
                 - name: gw\n    instances: pair\n  - name: files\n    instances: \
                 one\nadministrators:\n{}{}",
                nick.entry(Some(&nick), YEAR),
                anna.appointed(Some(&nick), YEAR, (written, &appointment)),
            ),
        )
        .expect("it reads");
        let entry = read
            .administrators
            .iter()
            .find(|entry| entry.name.value == "anna")
            .expect("anna");
        let rights = read.appointment(path, entry).expect("appointed").rights;
        // Each member is known by the pair's name, as the project names it.
        for member in ["gw-a", "gw-b"] {
            let known_as = read
                .machines
                .iter()
                .find(|machine| machine.name.value == member)
                .map(crate::project::Entry::known_as)
                .expect("a member");
            let place = Place {
                machine: &known_as,
                site: None,
            };
            assert!(rights.on(place).holds(Right::Rollout), "{member}");
        }
        let files = Place {
            machine: "files",
            site: None,
        };
        assert!(!rights.on(files).holds(Right::Rollout));
        read.with_places(|places| assert_eq!(places.machines, ["gw", "files"]));
    }

    /// Verifies: decision 0096. Technique: partition. Oracle: specification.
    /// Partition over an entry's state: an owner is admitted with `full`,
    /// an appointed administrator with the rights their admission grants,
    /// and one who asked is none of them. Oracle: decision 0096, what an
    /// authorisation of a signer is held to is the admitted list and its
    /// grants.
    #[test]
    fn the_admitted_are_listed_with_the_rights_their_admissions_grant() {
        let nick = Person::new("nick");
        let anna = Person::new("anna");
        let otto = Person::new("otto");
        let (written, appointment) = helpdesk("anna", false);
        let read = project(&[
            nick.entry(Some(&nick), YEAR),
            anna.appointed(Some(&nick), YEAR, (&written, &appointment)),
            otto.entry(None, YEAR),
        ])
        .expect("it reads");
        let path = "atomos.project.yaml";
        let admitted = read.admitted(path);
        let listed: Vec<(&str, &Grants)> = admitted
            .iter()
            .map(|each| (each.administrator.name.as_str(), &each.rights))
            .collect();
        assert_eq!(
            listed,
            [("nick", &Grants::full()), ("anna", &appointment.rights)]
        );
        assert_eq!(
            admitted[1].administrator,
            super::read(path, &read.administrators[1]).expect("a record")
        );
    }

    #[test]
    fn rights_the_catalogue_lacks_or_refuses_are_refused_at_their_field() {
        let nick = Person::new("nick");
        let anna = Person::new("anna");
        let owner = nick.entry(Some(&nick), YEAR);
        let (written, appointment) = helpdesk("anna", false);
        let good = anna.appointed(Some(&nick), YEAR, (&written, &appointment));
        let with = |from: &str, to: &str| {
            let changed = good.replace(from, to);
            assert_ne!(changed, good, "{from}");
            refused(&[owner.clone(), changed])
        };
        for (from, to, field, says) in [
            (
                "right: diagnostics",
                "right: owner",
                "administrators.rights.right",
                "not a right",
            ),
            (
                "sites: [office]",
                "sites: [berlin]",
                "administrators.rights.sites",
                "nothing of",
            ),
            (
                "sites: [office]",
                "machines: [nas]",
                "administrators.rights.machines",
                "a machine of the project",
            ),
            (
                "sites: [office]",
                "sites: [office, office]",
                "administrators.rights.sites",
                "a name twice",
            ),
            (
                "sites: [office]",
                "machines: [gw]\n        sites: [office]",
                "administrators.rights.sites",
                "machines and on sites at once",
            ),
            (
                "sites: [office]",
                "sites: []",
                "administrators.rights.sites",
                "empty list",
            ),
            (
                "sites: [office]",
                "machines: []",
                "administrators.rights.machines",
                "empty list",
            ),
            (
                "right: diagnostics",
                "right: lock",
                "administrators.rights.right",
                "twice",
            ),
            (
                "right: diagnostics",
                "right: full",
                "administrators.rights.right",
                "full",
            ),
            (
                "mail: anna@example.org",
                "mail: Anna <anna@example.org>",
                "administrators.mail",
                "not a mail address",
            ),
            (
                "mail: anna@example.org",
                "mail: nick@example.org",
                "administrators.mail",
                "twice",
            ),
            // One person's address in another case is the same person's.
            (
                "mail: anna@example.org",
                "mail: Nick@example.org",
                "administrators.mail",
                "twice",
            ),
        ] {
            let said = with(from, to);
            assert!(said.contains(field) && said.contains(says), "{to}: {said}");
        }
        // Full granted on chosen machines.
        let narrowed = owner.replace(
            "      - right: full\n",
            "      - right: full\n        machines: [gw]\n",
        );
        let said = refused(&[narrowed]);
        assert!(
            said.contains("administrators.rights.right") && said.contains("chosen machines"),
            "{said}"
        );
    }

    #[test]
    fn a_site_named_where_the_project_declares_none_is_refused_saying_so() {
        let nick = Person::new("nick");
        let anna = Person::new("anna");
        let owner = nick.entry(Some(&nick), YEAR);
        let (written, appointment) = helpdesk("anna", false);
        let good = anna.appointed(Some(&nick), YEAR, (&written, &appointment));
        let siteless = read(
            "atomos.project.yaml",
            &format!(
                "name: office\nmachines:\n  - name: gw\n    instances: one\nadministrators:\n{owner}{good}"
            ),
        )
        .expect_err("refused")
        .to_string();
        assert!(
            siteless.contains("\"office\", where the project declares no site"),
            "{siteless}"
        );
    }

    #[test]
    fn rights_are_an_admission_s_and_only_full_admits() {
        let nick = Person::new("nick");
        let anna = Person::new("anna");
        let bert = Person::new("bert");
        let owner = nick.entry(Some(&nick), YEAR);
        let (written, appointment) = helpdesk("anna", false);
        let helper = anna.appointed(Some(&nick), YEAR, (&written, &appointment));

        // Admitted to nothing, and rights before an admission.
        let bare = Appointment {
            rights: Grants::default(),
            ..bert.owner()
        };
        let said = refused(&[
            owner.clone(),
            bert.appointed(Some(&nick), YEAR, ("", &bare)),
        ]);
        assert!(
            said.contains("administrators.rights") && said.contains("admitted to no right"),
            "{said}"
        );
        let asking = format!("{}{FULL}", bert.entry(None, YEAR));
        let said = refused(&[owner.clone(), asking]);
        assert!(
            said.contains("administrators.rights") && said.contains("not admitted"),
            "{said}"
        );

        // Admitted by one who does not hold full.
        let said = refused(&[owner.clone(), helper.clone(), bert.entry(Some(&anna), YEAR)]);
        assert!(
            said.contains("administrators.admitted.by") && said.contains("does not hold `full`"),
            "{said}"
        );
        // The first, admitting themselves to less than full.
        let (written, appointment) = helpdesk("nick", false);
        let said = refused(&[nick.appointed(Some(&nick), YEAR, (&written, &appointment))]);
        assert!(said.contains("does not hold `full`"), "{said}");

        // Rights changed after the admission: a forgery.
        let widened = helper.replace("        sites: [office]\n", "");
        let said = refused(&[owner.clone(), widened]);
        assert!(said.contains("administrators.admitted.signature"), "{said}");
        let staff = helper.replace("    rights:", "    external: true\n    rights:");
        let said = refused(&[owner, staff]);
        assert!(said.contains("administrators.admitted.signature"), "{said}");
    }

    mod properties {
        //! A renewal holds made on any day the key before renewed on, and on
        //! no other.

        use proptest::prelude::*;

        use super::{Person, YEAR, project};

        proptest! {
            // Each case makes two keys and signs twice: a few dozen show the
            // boundary as well as the tier's count would, at a fraction of it.
            #![proptest_config(atomos_testkit::properties::with_cases(48))]

            #[test]
            fn a_renewal_holds_exactly_on_the_days_the_key_before_renews_on(
                offset in -40_i64..440,
            ) {
                let nick = Person::new("nick");
                let next = Person::new("nick");
                let made: atomos_vault::administrator::Day = YEAR.0.parse().expect("a day");
                let created = made.days_later(offset);
                let expires = created.years_later(1);
                let entry = nick.renewed_to(
                    &next,
                    &nick,
                    (YEAR, (&created.to_string(), &expires.to_string())),
                );
                let renews = (0..365 + 30).contains(&offset);
                prop_assert_eq!(project(&[entry]).is_ok(), renews, "{}", created);
            }
        }
    }
}
