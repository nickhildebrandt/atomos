// SPDX-License-Identifier: Apache-2.0

//! `recovery`: the project's one recovery key (Q-384) -- its public half,
//! the day it was made, the scope its key is derived for, the administrator
//! who vouched for it, every use of it, and the keys it replaced. The
//! private half is the 27 words `atomos init` shows once, written on paper
//! by hand and typed back before anything is made; the project's file
//! never holds it, nor does the vault.
//!
//! ```yaml
//! recovery:
//!   key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB5osusUa99xJpyzfoU/O5Y1zWZ7EjVCZ6nLyjRUbW2h
//!   created: 2026-12-12
//!   scope: office
//!   made:
//!     by: ada
//!     signature: |
//!       -----BEGIN SSH SIGNATURE-----
//!       ...
//!   used:
//!     - on: 2027-03-01
//!       admitted: bert
//!       fingerprint: SHA256:WuwjAHPd4CL85E1jluoJVuwr2OV9itnO3dHdZqoArcw
//!       admission: SHA256:1x0ZKyYwZ0v5Cq8kQbH6l7mZ0qH0iWqK8m3Jx0o1uJk
//!       signature: |
//!         ...
//!       confirmed:
//!         by: ada
//!         because: ada was away for a month, and bert had to publish the fix
//!         signature: |
//!           ...
//!   rotated:
//!     - key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAID6DYPdutFFRzyN7Dd21NItmXusqxONngsVrKPwy3VOk
//!       created: 2026-06-01
//!       scope: office
//!       replaced: 2026-12-12
//!       uses: 0
//!       by: ada
//!       signature: |
//!         ...
//!   printed:
//!     - on: 2026-12-12
//!       by: ada
//!       key: SHA256:WuwjAHPd4CL85E1jluoJVuwr2OV9itnO3dHdZqoArcw
//!       name: office
//!       domain: office.example
//!       signature: |
//!         ...
//! ```
//!
//! Nothing in the block is taken on the file's word. The key is a root of
//! the administrators' admissions beside the first administrator, vouched
//! for by an administrator the list admits; each key it replaced is linked
//! to the next by an administrator's signature over both, which names the
//! uses the replaced key had made -- how many, and their digest -- so that
//! nothing it signs after is taken, whatever day it says. An entry
//! `admitted` `by: recovery` stands for a use recorded under `used`, signed
//! by the key, that names that very admission by its signature's digest.
//! Every use is said by `validate`, `build` and `test` until an
//! administrator admitted independently of it confirms it, signing the
//! use and the reason: an acknowledgement by the warning's identifier in
//! `acknowledge` would silence the next use, unread, and one written by hand
//! is anyone's.
//!
//! Each print of the emergency sheet (roadmap M18.28) -- the paper the
//! key's words are written on by hand -- is recorded under `printed`,
//! signed by the administrator who printed it, with what the paper says of
//! the project that may change after: its name, its domain and its root's
//! fingerprint. Where the last print of the current key says otherwise than
//! the project now does, `validate`, `build` and `test` say so
//! ([`outdated`]): a paper that names another domain or another root
//! misleads whoever holds it on the day it is needed.

use atomos_brake::kept::NAME;
use atomos_vault::administrator::{
    self, Confirmation, Day, PublicKey, RecoveryUse, Rotation, Signature,
};
use atomos_yaml::Spanned;
use serde::Deserialize;

use super::administrators::{Administrator, Admission, invalid};
use super::at;
use super::text::{self, TextField};
use super::units;
use crate::error::Error;
use crate::schema::registry::{Absence, Block, Described, Field, Kind};
use crate::warnings::{self, Warning};

/// What an administrator's `admitted.by` says of an admission the recovery
/// key made: a word no administrator may be named.
pub const BY: &str = "recovery";

/// The project's recovery key.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recovery {
    /// Its public key, as OpenSSH writes it: `ssh-ed25519 <base64>`.
    pub key: Spanned<String>,
    /// The day it was made, `YYYY-MM-DD`.
    pub created: Spanned<String>,
    /// The scope its key is derived for: the project's name the day it
    /// was made, signed with it, so that renaming the project changes no
    /// key.
    pub scope: Spanned<String>,
    /// The administrator who vouched for it, and their signature over it.
    pub made: Admission,
    /// Every use of it, oldest first.
    #[serde(default)]
    pub used: Vec<Use>,
    /// The keys it replaced, oldest first.
    #[serde(default)]
    pub rotated: Vec<Rotated>,
    /// Every print of its emergency sheet, oldest first.
    #[serde(default)]
    pub printed: Vec<Printed>,
}

impl Described for Recovery {
    const BLOCK: &'static Block = {
        let (key, created, scope, made, used, rotated, printed) = match None::<&Self> {
            Some(Self {
                key,
                created,
                scope,
                made,
                used,
                rotated,
                printed,
            }) => (
                Some(key),
                Some(created),
                Some(scope),
                Some(made),
                Some(used),
                Some(rotated),
                Some(printed),
            ),
            None => (None, None, None, None, None, None, None),
        };
        &Block {
            name: "Recovery",
            help: "The project's recovery key.",
            closed: true,
            fields: &[
                Field::of(
                    key,
                    "key",
                    Kind::Record,
                    Absence::Refused(
                        "written by atomos's admin commands and signed; never by hand",
                    ),
                    "Its public key, as OpenSSH writes it: `ssh-ed25519 <base64>`.",
                ),
                Field::of(
                    created,
                    "created",
                    Kind::Record,
                    Absence::Refused(
                        "written by atomos's admin commands and signed; never by hand",
                    ),
                    "The day it was made, `YYYY-MM-DD`.",
                ),
                Field::of(
                    scope,
                    "scope",
                    Kind::Record,
                    Absence::Refused(
                        "written by atomos's admin commands and signed; never by hand",
                    ),
                    "The scope its key is derived for: the project's name the day it was made, \
                        signed with it, so that renaming the project changes no key.",
                ),
                Field::of(
                    made,
                    "made",
                    Kind::Record,
                    Absence::Refused(
                        "written by atomos's admin commands and signed; never by hand",
                    ),
                    "The administrator who vouched for it, and their signature over it.",
                ),
                Field::of(
                    used,
                    "used",
                    Kind::Record,
                    Absence::Nothing("none: never used"),
                    "Every use of it, oldest first.",
                ),
                Field::of(
                    rotated,
                    "rotated",
                    Kind::Record,
                    Absence::Nothing("none: the first recovery key"),
                    "The keys it replaced, oldest first.",
                ),
                Field::of(
                    printed,
                    "printed",
                    Kind::Record,
                    Absence::Nothing("none: no emergency sheet printed"),
                    "Every print of its emergency sheet, oldest first.",
                ),
            ],
        }
    };
}

/// One use of the recovery key: the record its signature makes.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Use {
    /// The day it was used.
    pub on: Spanned<String>,
    /// The administrator it admitted.
    pub admitted: Spanned<String>,
    /// Their key's fingerprint, `SHA256:…`.
    pub fingerprint: Spanned<String>,
    /// The digest of the admission's signature, `SHA256:…`: the admission
    /// this use made, and no other.
    pub admission: Spanned<String>,
    /// The recovery key's signature over the record, armoured as `ssh-keygen
    /// -Y sign -n atomos-recovery-use` writes it.
    pub signature: Spanned<String>,
    /// An administrator's word that the use is known, and why it is right.
    #[serde(default)]
    pub confirmed: Option<Confirmed>,
}

impl Described for Use {
    const BLOCK: &'static Block = {
        let (on, admitted, fingerprint, admission, signature, confirmed) = match None::<&Self> {
            Some(Self {
                on,
                admitted,
                fingerprint,
                admission,
                signature,
                confirmed,
            }) => (
                Some(on),
                Some(admitted),
                Some(fingerprint),
                Some(admission),
                Some(signature),
                Some(confirmed),
            ),
            None => (None, None, None, None, None, None),
        };
        &Block {
            name: "Use",
            help: "One use of the recovery key: the record its signature makes.",
            closed: true,
            fields: &[
                Field::of(
                    on,
                    "on",
                    Kind::Record,
                    Absence::Refused(
                        "written by atomos's admin commands and signed; never by hand",
                    ),
                    "The day it was used.",
                ),
                Field::of(
                    admitted,
                    "admitted",
                    Kind::Record,
                    Absence::Refused(
                        "written by atomos's admin commands and signed; never by hand",
                    ),
                    "The administrator it admitted.",
                ),
                Field::of(
                    fingerprint,
                    "fingerprint",
                    Kind::Record,
                    Absence::Refused(
                        "written by atomos's admin commands and signed; never by hand",
                    ),
                    "Their key's fingerprint, `SHA256:\u{2026}`.",
                ),
                Field::of(
                    admission,
                    "admission",
                    Kind::Record,
                    Absence::Refused(
                        "written by atomos's admin commands and signed; never by hand",
                    ),
                    "The digest of the admission's signature, `SHA256:\u{2026}`: the admission \
                        this use made, and no other.",
                ),
                Field::of(
                    signature,
                    "signature",
                    Kind::Record,
                    Absence::Refused(
                        "written by atomos's admin commands and signed; never by hand",
                    ),
                    "The recovery key's signature over the record, armoured as `ssh-keygen -Y sign \
                        -n atomos-recovery-use` writes it.",
                ),
                Field::of(
                    confirmed,
                    "confirmed",
                    Kind::Record,
                    Absence::Nothing("not yet confirmed"),
                    "An administrator's word that the use is known, and why it is right.",
                ),
            ],
        }
    };
}

/// An administrator's confirmation of one use.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Confirmed {
    /// The administrator: one the list admits independently of the use --
    /// whose admission leads back neither through the one it admitted nor
    /// through another use nobody independent confirmed ([`dependent`]).
    pub by: Spanned<String>,
    /// Why the use is right: a sentence on one line, required.
    pub because: Spanned<String>,
    /// Their signature over the use and `because`, armoured as `ssh-keygen
    /// -Y sign -n atomos-recovery-confirmation` writes it.
    pub signature: Spanned<String>,
}

impl Described for Confirmed {
    const BLOCK: &'static Block = {
        let (by, because, signature) = match None::<&Self> {
            Some(Self {
                by,
                because,
                signature,
            }) => (Some(by), Some(because), Some(signature)),
            None => (None, None, None),
        };
        &Block {
            name: "Confirmed",
            help: "An administrator's confirmation of one use.",
            closed: true,
            fields: &[
                Field::of(
                    by,
                    "by",
                    Kind::Record,
                    Absence::Refused(
                        "written by atomos's admin commands and signed; never by hand",
                    ),
                    "The administrator: one the list admits independently of the use -- whose \
                        admission leads back neither through the one it admitted nor through \
                        another use nobody independent confirmed (`dependent`).",
                ),
                Field::of(
                    because,
                    "because",
                    Kind::Record,
                    Absence::Refused(
                        "written by atomos's admin commands and signed; never by hand",
                    ),
                    "Why the use is right: a sentence on one line, required.",
                ),
                Field::of(
                    signature,
                    "signature",
                    Kind::Record,
                    Absence::Refused(
                        "written by atomos's admin commands and signed; never by hand",
                    ),
                    "Their signature over the use and `because`, armoured as `ssh-keygen -Y sign \
                        -n atomos-recovery-confirmation` writes it.",
                ),
            ],
        }
    };
}

/// A recovery key the current one replaced.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rotated {
    /// The key, as OpenSSH writes it.
    pub key: Spanned<String>,
    /// The day it was made.
    pub created: Spanned<String>,
    /// The scope its key was derived for.
    pub scope: Spanned<String>,
    /// The day it was replaced: the day the next key was made.
    pub replaced: Spanned<String>,
    /// How many of `used`, from the first, stood when it was replaced: what
    /// it signed that is taken.
    pub uses: Spanned<usize>,
    /// The administrator who replaced it.
    pub by: Spanned<String>,
    /// Their signature over the key, the next, and the uses, armoured as
    /// `ssh-keygen -Y sign -n atomos-recovery-rotation` writes it.
    pub signature: Spanned<String>,
}

impl Described for Rotated {
    const BLOCK: &'static Block = {
        let (key, created, scope, replaced, uses, by, signature) = match None::<&Self> {
            Some(Self {
                key,
                created,
                scope,
                replaced,
                uses,
                by,
                signature,
            }) => (
                Some(key),
                Some(created),
                Some(scope),
                Some(replaced),
                Some(uses),
                Some(by),
                Some(signature),
            ),
            None => (None, None, None, None, None, None, None),
        };
        &Block {
            name: "Rotated",
            help: "A recovery key the current one replaced.",
            closed: true,
            fields: &[
                Field::of(
                    key,
                    "key",
                    Kind::Record,
                    Absence::Refused(
                        "written by atomos's admin commands and signed; never by hand",
                    ),
                    "The key, as OpenSSH writes it.",
                ),
                Field::of(
                    created,
                    "created",
                    Kind::Record,
                    Absence::Refused(
                        "written by atomos's admin commands and signed; never by hand",
                    ),
                    "The day it was made.",
                ),
                Field::of(
                    scope,
                    "scope",
                    Kind::Record,
                    Absence::Refused(
                        "written by atomos's admin commands and signed; never by hand",
                    ),
                    "The scope its key was derived for.",
                ),
                Field::of(
                    replaced,
                    "replaced",
                    Kind::Record,
                    Absence::Refused(
                        "written by atomos's admin commands and signed; never by hand",
                    ),
                    "The day it was replaced: the day the next key was made.",
                ),
                Field::of(
                    uses,
                    "uses",
                    Kind::Record,
                    Absence::Refused(
                        "written by atomos's admin commands and signed; never by hand",
                    ),
                    "How many of `used`, from the first, stood when it was replaced: what it \
                        signed that is taken.",
                ),
                Field::of(
                    by,
                    "by",
                    Kind::Record,
                    Absence::Refused(
                        "written by atomos's admin commands and signed; never by hand",
                    ),
                    "The administrator who replaced it.",
                ),
                Field::of(
                    signature,
                    "signature",
                    Kind::Record,
                    Absence::Refused(
                        "written by atomos's admin commands and signed; never by hand",
                    ),
                    "Their signature over the key, the next, and the uses, armoured as `ssh-keygen \
                        -Y sign -n atomos-recovery-rotation` writes it.",
                ),
            ],
        }
    };
}

/// One print of the emergency sheet: the record the signature of the
/// administrator who printed it makes.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Printed {
    /// The day it was printed.
    pub on: Spanned<String>,
    /// The administrator who printed it: one who holds `full`.
    pub by: Spanned<String>,
    /// The fingerprint of the recovery key it is the paper of, `SHA256:…`.
    pub key: Spanned<String>,
    /// The project's name it says.
    pub name: Spanned<String>,
    /// The project's domain it says, where the project named one.
    #[serde(default)]
    pub domain: Option<Spanned<String>>,
    /// The fingerprint of the project's root it says, where the project
    /// had one: the SHA-256 of its certificate, as a browser shows it.
    #[serde(default)]
    pub root: Option<Spanned<String>>,
    /// Their signature over the print, armoured as `ssh-keygen -Y sign -n
    /// atomos-recovery-sheet` writes it.
    pub signature: Spanned<String>,
}

impl Described for Printed {
    const BLOCK: &'static Block = {
        let (on, by, key, name, domain, root, signature) = match None::<&Self> {
            Some(Self {
                on,
                by,
                key,
                name,
                domain,
                root,
                signature,
            }) => (
                Some(on),
                Some(by),
                Some(key),
                Some(name),
                Some(domain),
                Some(root),
                Some(signature),
            ),
            None => (None, None, None, None, None, None, None),
        };
        &Block {
            name: "Printed",
            help: "One print of the emergency sheet: the record the signature of the \
                   administrator who printed it makes.",
            closed: true,
            fields: &[
                Field::of(
                    on,
                    "on",
                    Kind::Record,
                    Absence::Refused(
                        "written by atomos's admin commands and signed; never by hand",
                    ),
                    "The day it was printed.",
                ),
                Field::of(
                    by,
                    "by",
                    Kind::Record,
                    Absence::Refused(
                        "written by atomos's admin commands and signed; never by hand",
                    ),
                    "The administrator who printed it: one who holds `full`.",
                ),
                Field::of(
                    key,
                    "key",
                    Kind::Record,
                    Absence::Refused(
                        "written by atomos's admin commands and signed; never by hand",
                    ),
                    "The fingerprint of the recovery key it is the paper of, `SHA256:\u{2026}`.",
                ),
                Field::of(
                    name,
                    "name",
                    Kind::Record,
                    Absence::Refused(
                        "written by atomos's admin commands and signed; never by hand",
                    ),
                    "The project's name it says.",
                ),
                Field::of(
                    domain,
                    "domain",
                    Kind::Record,
                    Absence::Nothing("none: the project named no domain"),
                    "The project's domain it says, where the project named one.",
                ),
                Field::of(
                    root,
                    "root",
                    Kind::Record,
                    Absence::Nothing("none: the project had no root yet"),
                    "The fingerprint of the project's root it says, where the project had one: \
                        the SHA-256 of its certificate, as a browser shows it.",
                ),
                Field::of(
                    signature,
                    "signature",
                    Kind::Record,
                    Absence::Refused(
                        "written by atomos's admin commands and signed; never by hand",
                    ),
                    "Their signature over the print, armoured as `ssh-keygen -Y sign -n \
                        atomos-recovery-sheet` writes it.",
                ),
            ],
        }
    };
}

/// A recovery key read: its record, and, for one that was replaced, the
/// day it was and how many uses its replacement covers.
struct Held {
    /// Its key and its day.
    record: administrator::Recovery,
    /// The day it was replaced and the uses covered; none for the current
    /// one.
    replaced: Option<(Day, usize)>,
}

/// The day a field says.
fn day(path: &str, field: &Spanned<String>, name: &str) -> Result<Day, Error> {
    field.value.parse::<Day>().map_err(|_| {
        invalid(
            path,
            at(field),
            name,
            ("not a date", "YYYY-MM-DD, a day the calendar has"),
            format!("{:?}", field.value),
            "write the day as atomos wrote it",
        )
    })
}

/// The scope a field says a recovery key was derived under.
fn scope(path: &str, field: &Spanned<String>, name: &str) -> Result<String, Error> {
    administrator::Recovery::scoped(&field.value)
        .map(str::to_owned)
        .map_err(|error| {
            invalid(
                path,
                at(field),
                name,
                ("not a scope", "the project's name, on one line"),
                format!("{:?}: {}", field.value, atomos_error::said(&error)),
                "write the scope atomos wrote",
            )
        })
}

/// The key a field says.
fn key(path: &str, field: &Spanned<String>, name: &str) -> Result<PublicKey, Error> {
    PublicKey::read(&field.value).map_err(|error| {
        invalid(
            path,
            at(field),
            name,
            (
                "not a recovery key's public half",
                "ssh-ed25519 and its base64",
            ),
            format!("{:?}: {}", field.value, atomos_error::said(&error)),
            "write the public key `atomos init` or `atomos key create recovery` wrote",
        )
    })
}

/// The digest a field says, `SHA256:…`.
fn digest<'a>(path: &str, field: &'a Spanned<String>, name: &str) -> Result<&'a str, Error> {
    if field.value.starts_with("SHA256:") {
        return Ok(&field.value);
    }
    Err(invalid(
        path,
        at(field),
        name,
        ("not a digest", "SHA256: and its base64"),
        format!("{:?}", field.value),
        "write what `atomos admin add --recovery` wrote",
    ))
}

/// The signature a field holds, armoured.
fn armoured(path: &str, field: &Spanned<String>, name: &str) -> Result<Signature, Error> {
    Signature::read(&field.value).map_err(|error| {
        invalid(
            path,
            at(field),
            name,
            (
                "not a signature",
                "one armoured as `ssh-keygen -Y sign` writes it",
            ),
            atomos_error::said(&error),
            "put back what atomos wrote, as the repository's history has it",
        )
    })
}

/// The recovery key the project's file names now, as atomos's record of it.
///
/// # Errors
///
/// [`Error`] at its `key`, `created` or `scope`, where one is not what it
/// says.
pub fn read(path: &str, recovery: &Recovery) -> Result<administrator::Recovery, Error> {
    Ok(administrator::Recovery {
        key: key(path, &recovery.key, "recovery.key")?,
        created: day(path, &recovery.created, "recovery.created")?,
        scope: scope(path, &recovery.scope, "recovery.scope")?,
    })
}

/// Every recovery key the file names, the current one last.
fn held(path: &str, recovery: &Recovery) -> Result<Vec<Held>, Error> {
    let mut keys = Vec::with_capacity(recovery.rotated.len() + 1);
    for rotated in &recovery.rotated {
        keys.push(Held {
            record: administrator::Recovery {
                key: key(path, &rotated.key, "recovery.rotated.key")?,
                created: day(path, &rotated.created, "recovery.rotated.created")?,
                scope: scope(path, &rotated.scope, "recovery.rotated.scope")?,
            },
            replaced: Some((
                day(path, &rotated.replaced, "recovery.rotated.replaced")?,
                rotated.uses.value,
            )),
        });
    }
    keys.push(Held {
        record: read(path, recovery)?,
        replaced: None,
    });
    Ok(keys)
}

/// The use `used` as the record its signature is over.
///
/// # Errors
///
/// [`Error`] at the first of its fields that is not what it says.
pub fn record(path: &str, used: &Use) -> Result<RecoveryUse, Error> {
    let on = day(path, &used.on, "recovery.used.on")?;
    units::named(
        path,
        "recovery.used.admitted",
        &used.admitted,
        NAME,
        "names the administrator the recovery key admitted",
    )?;
    if !used.fingerprint.value.starts_with("SHA256:") {
        return Err(invalid(
            path,
            at(&used.fingerprint),
            "recovery.used.fingerprint",
            ("not a key's fingerprint", "SHA256: and its base64"),
            format!("{:?}", used.fingerprint.value),
            "write the fingerprint `atomos admin add --recovery` wrote",
        ));
    }
    Ok(RecoveryUse {
        on,
        admitted: used.admitted.value.clone(),
        fingerprint: used.fingerprint.value.clone(),
        admission: digest(path, &used.admission, "recovery.used.admission")?.to_owned(),
    })
}

/// Every use of `recovery`, read: each record and the recovery key's
/// signature over it, oldest first -- what a replacement covers.
///
/// # Errors
///
/// [`Error`] at the first field that is not what it says.
pub fn uses(path: &str, recovery: &Recovery) -> Result<Vec<(RecoveryUse, Signature)>, Error> {
    recovery
        .used
        .iter()
        .map(|used| {
            Ok((
                record(path, used)?,
                armoured(path, &used.signature, "recovery.used.signature")?,
            ))
        })
        .collect()
}

/// Every replacement of `recovery`'s key, as the administrator who made it
/// signed it -- or, for one written by hand, as one would have: the key and
/// the next, and the uses before it, as many as there are.
///
/// # Errors
///
/// [`Error`] at the first field that is not what it says.
pub fn rotations(path: &str, recovery: &Recovery) -> Result<Vec<Rotation>, Error> {
    let keys = held(path, recovery)?;
    let read_uses = uses(path, recovery)?;
    Ok(keys
        .windows(2)
        .map(|pair| {
            let covered = pair[0]
                .replaced
                .map_or(0, |(_, covered)| covered.min(read_uses.len()));
            Rotation {
                replaced: pair[0].record.clone(),
                by: pair[1].record.clone(),
                uses: covered,
                covers: administrator::covered(&read_uses[..covered]),
            }
        })
        .collect())
}

/// The recovery key of `keys` that made `signature`, the `index`th of the
/// uses -- or an admission that use names: a key held now, or one replaced
/// whose replacement covers that use. What a key replaced signs past what
/// its replacement covers is refused, whatever day it says.
fn signer<'a>(
    keys: &'a [Held],
    signature: &Signature,
    index: usize,
) -> Result<&'a administrator::Recovery, administrator::Error> {
    let Some(held) = keys
        .iter()
        .find(|held| &held.record.key == signature.signer())
    else {
        return Err(administrator::Error::Signature {
            why: format!(
                "it is signed by {}, which is no recovery key of the project's",
                signature.signer().fingerprint()
            ),
        });
    };
    match held.replaced {
        Some((replaced, covered)) if index >= covered => Err(administrator::Error::Signature {
            why: format!(
                "it is signed by the recovery key {}, which was replaced on {replaced} covering \
                 the first {covered} use(s), and this is use {}: what a key replaced signs past \
                 what its replacement covers is taken for nothing",
                held.record.key.fingerprint(),
                index + 1
            ),
        }),
        _ => Ok(&held.record),
    }
}

/// The administrator `by` names, as atomos's record of their key: an owner
/// the list admits, who holds `full` (decision 0096) -- the recovery key
/// admits administrators, `full` among them, so whoever vouches for it,
/// replaces it or confirms its use holds every right already.
fn administrator_named(
    path: &str,
    list: &[Administrator],
    (by, name): (&Spanned<String>, &str),
    remedy: &str,
) -> Result<administrator::Administrator, Error> {
    units::named(path, name, by, NAME, "names an administrator of the list")?;
    let Some(entry) = list
        .iter()
        .filter(|entry| entry.admitted.is_some())
        .find(|entry| entry.name.value == by.value)
    else {
        return Err(invalid(
            path,
            at(by),
            name,
            ("nobody the list admits", "an administrator of the list"),
            format!("{:?}", by.value),
            remedy,
        ));
    };
    if !super::administrators::holds_full(entry) {
        return Err(invalid(
            path,
            at(by),
            name,
            (
                "an administrator who holds no `full`",
                "an owner of the project, who holds `full` (decision 0096)",
            ),
            format!("{:?}", by.value),
            "the recovery key admits administrators to every right, so it is an owner's to \
             vouch for, replace and confirm: an owner signs it anew",
        ));
    }
    super::administrators::read(path, entry)
}

/// The recovery key on its own terms, and against the administrators of
/// `list`: vouched for by an administrator admitted; each key it replaced
/// linked to the next by an administrator's signature, which covers the
/// uses it made; every key once, and none an administrator's; each use
/// signed by a recovery key of the file's that may sign it; each
/// confirmation an administrator's signature, with a reason.
///
/// # Errors
///
/// [`Error`] at the first field that is wrong.
pub fn validate(path: &str, recovery: &Recovery, list: &[Administrator]) -> Result<(), Error> {
    let keys = held(path, recovery)?;
    let current = &keys[keys.len() - 1].record;
    vouched(path, recovery, current, list)?;
    let read_uses = uses(path, recovery)?;
    linked(path, recovery, (&keys, &read_uses), list)?;
    distinct(path, recovery, &keys, list)?;
    for (index, (used, (record, signature))) in recovery.used.iter().zip(&read_uses).enumerate() {
        signer(&keys, signature, index)
            .and_then(|key| record.is_signed(signature, key))
            .map_err(|error| {
                invalid(
                    path,
                    at(&used.signature),
                    "recovery.used.signature",
                    (
                        "not a recovery key's signature over this use",
                        "the signature `atomos admin add --recovery` wrote",
                    ),
                    atomos_error::said(&error),
                    "a use is recorded by the recovery key itself; one changed after, or written \
                     by hand, is no record -- put back what the repository's history has",
                )
            })?;
        if let Some(confirmed) = &used.confirmed {
            known(path, (confirmed, record), (recovery, list))?;
        }
    }
    Ok(())
}

/// Refused where the administrator `made` names is not one the list admits,
/// or the signature is not theirs over `current`.
fn vouched(
    path: &str,
    recovery: &Recovery,
    current: &administrator::Recovery,
    list: &[Administrator],
) -> Result<(), Error> {
    let made = &recovery.made;
    let admitter = administrator_named(
        path,
        list,
        (&made.by, "recovery.made.by"),
        "an administrator makes the recovery key, with `atomos init` or `atomos key create \
         recovery`; one removed is replaced as its voucher by whoever removed them",
    )?;
    Signature::read(&made.signature.value)
        .and_then(|signature| current.is_made(&signature, &admitter))
        .map_err(|error| {
            invalid(
                path,
                at(&made.signature),
                "recovery.made.signature",
                (
                    "not the administrator's signature over the recovery key",
                    "the signature `atomos init` or `atomos key create recovery` wrote",
                ),
                atomos_error::said(&error),
                "a recovery key changed after it was made is made anew with `atomos key rotate \
                 recovery`",
            )
        })
}

/// Refused where a key of `keys` is not linked to the next: replaced on
/// another day than the next was made, covering other uses than those
/// before, or not by the signature of the administrator `by` names over the
/// two keys and the uses it covers.
fn linked(
    path: &str,
    recovery: &Recovery,
    (keys, read_uses): (&[Held], &[(RecoveryUse, Signature)]),
    list: &[Administrator],
) -> Result<(), Error> {
    let statements = rotations(path, recovery)?;
    let mut before = 0;
    for ((index, rotated), rotation) in recovery.rotated.iter().enumerate().zip(statements) {
        let (was, next) = (&keys[index], &keys[index + 1].record);
        if was.replaced.map(|(day, _)| day) != Some(next.created)
            || was.record.created > next.created
        {
            return Err(invalid(
                path,
                at(&rotated.replaced),
                "recovery.rotated.replaced",
                (
                    "a recovery key replaced on another day than the next was made",
                    "the day the next key was made, and not before its own",
                ),
                format!(
                    "{}, and the next key was made {}",
                    rotated.replaced.value, next.created
                ),
                "a key is replaced by `atomos key rotate recovery`, which writes both days",
            ));
        }
        let covered = rotated.uses.value;
        if covered < before || covered > read_uses.len() {
            return Err(invalid(
                path,
                at(&rotated.uses),
                "recovery.rotated.uses",
                (
                    "more uses than there are, or fewer than a key replaced before covers",
                    "how many uses stood when the key was replaced",
                ),
                format!(
                    "{covered}, of {} use(s), after {before} covered before",
                    read_uses.len()
                ),
                "put back what `atomos key rotate recovery` wrote",
            ));
        }
        before = covered;
        let replacer = administrator_named(
            path,
            list,
            (&rotated.by, "recovery.rotated.by"),
            "an administrator replaces the recovery key, with `atomos key rotate recovery`; \
             one removed is replaced as its signer by whoever removed them",
        )?;
        Signature::read(&rotated.signature.value)
            .and_then(|signature| rotation.is_signed(&signature, &replacer))
            .map_err(|error| {
                invalid(
                    path,
                    at(&rotated.signature),
                    "recovery.rotated.signature",
                    (
                        "not the administrator's signature over this replacement",
                        "the signature `atomos key rotate recovery` wrote, over the key, the \
                         next and the uses before",
                    ),
                    atomos_error::said(&error),
                    "a replacement, or a use before it, changed after, or written by hand, is \
                     none -- put back what the repository's history has",
                )
            })?;
    }
    Ok(())
}

/// Refused where a recovery key of `keys` is in the file twice, or is an
/// administrator's of `list`, held now or before.
fn distinct(
    path: &str,
    recovery: &Recovery,
    keys: &[Held],
    list: &[Administrator],
) -> Result<(), Error> {
    let written = recovery
        .rotated
        .iter()
        .map(|rotated| (&rotated.key, "recovery.rotated.key"))
        .chain([(&recovery.key, "recovery.key")]);
    let mut administrators = Vec::new();
    for entry in list {
        administrators.push(super::administrators::read(path, entry)?.key);
        administrators.extend(
            super::administrators::renewed(path, entry)?
                .into_iter()
                .map(|record| record.key),
        );
    }
    for (index, (field, name)) in written.enumerate() {
        let key = &keys[index].record.key;
        let twice = keys[..index].iter().any(|held| &held.record.key == key);
        if twice || administrators.contains(key) {
            return Err(invalid(
                path,
                at(field),
                name,
                (
                    "a recovery key held twice, or an administrator's",
                    "a key of its own, made by atomos",
                ),
                format!("{key}"),
                "the recovery key is made by atomos and printed, and no administrator holds it: \
                 replace it with `atomos key rotate recovery`",
            ));
        }
    }
    Ok(())
}

/// Refused where `confirmed`, of the use `record`, is not the signature
/// of an administrator the list admits, other than the one the use
/// admitted, over the use and a reason on one line.
fn known(
    path: &str,
    (confirmed, record): (&Confirmed, &RecoveryUse),
    (recovery, list): (&Recovery, &[Administrator]),
) -> Result<(), Error> {
    let because = text::read(path, TextField::Confirmation, &confirmed.because)?;
    if because.trim().is_empty() || because.chars().any(char::is_control) {
        return Err(invalid(
            path,
            at(&confirmed.because),
            TextField::Confirmation.word(),
            (
                "no reason, or more than a line",
                &TextField::Confirmation.expected(),
            ),
            format!("{because:?}"),
            "say on one line why the recovery key was used rightly, as a confirmation of a \
             warning does",
        ));
    }
    let signer_of = administrator_named(
        path,
        list,
        (&confirmed.by, "recovery.used.confirmed.by"),
        "an administrator confirms a use with `atomos admin confirm`",
    )?;
    if let Some(through) = dependent(recovery, list, &record.admitted, &signer_of.name) {
        return Err(invalid(
            path,
            at(&confirmed.by),
            "recovery.used.confirmed.by",
            (
                "an administrator whose admission leads back through the use, or through \
                 another nobody confirmed",
                "an administrator admitted independently of it: nobody vouches for their own \
                 admission",
            ),
            format!("{:?}, by way of {through}", confirmed.by.value),
            "it can be confirmed once an administrator admitted independently of it signs, \
             with `atomos admin confirm`",
        ));
    }
    let confirmation = Confirmation {
        used: record.clone(),
        because: because.to_owned(),
    };
    Signature::read(&confirmed.signature.value)
        .and_then(|signature| confirmation.is_signed(&signature, &signer_of))
        .map_err(|error| {
            invalid(
                path,
                at(&confirmed.signature),
                "recovery.used.confirmed.signature",
                (
                    "not the administrator's signature over this use and its reason",
                    "the signature `atomos admin confirm` wrote",
                ),
                atomos_error::said(&error),
                "a confirmation written or changed by hand is none: confirm the use with \
                 `atomos admin confirm`",
            )
        })
}

/// Where the admission of `name`, an administrator of `list`, leads back
/// through `admitted` -- whom a use of the recovery key admitted -- or
/// through an admission by the recovery key whose use nobody confirmed,
/// or whose confirmer's own admission does: the administrator it leads
/// through, said. None where it leads back to the first administrator by
/// way of none of them. Dates play no part: they are their signer's word.
/// A walk that comes round to an administrator again is one too, and ends
/// there.
#[must_use]
pub fn dependent(
    recovery: &Recovery,
    list: &[Administrator],
    admitted: &str,
    name: &str,
) -> Option<String> {
    // The one root: the first entry that admits itself. Any other that does
    // is refused as the list is read; here it is no root either.
    let founder = list
        .iter()
        .find(|entry| {
            entry
                .admitted
                .as_ref()
                .is_some_and(|admission| admission.by.value == entry.name.value)
        })
        .map(|entry| entry.name.value.as_str());
    let mut seen: Vec<&str> = Vec::new();
    let mut at = name;
    loop {
        if at == admitted {
            return Some(format!("{at}, whom the use admitted"));
        }
        if seen.contains(&at) {
            return Some(format!("{at}, whose admission comes round to itself"));
        }
        seen.push(at);
        let Some((entry, admission)) = list
            .iter()
            .find(|entry| entry.name.value == at)
            .and_then(|entry| Some((entry, entry.admitted.as_ref()?)))
        else {
            return Some(format!("{at}, whom nobody admitted"));
        };
        if admission.by.value == at {
            return (founder != Some(at)).then(|| {
                format!("{at}, who admits themselves and is not the first administrator")
            });
        }
        if admission.by.value != BY {
            at = &admission.by.value;
            continue;
        }
        // Admitted by the recovery key: clean only by way of the
        // confirmation of that very use.
        let named = Signature::read(&admission.signature.value)
            .map_or_else(|_| String::new(), |signature| signature.digest());
        let Some(confirmed) = recovery
            .used
            .iter()
            .find(|used| used.admitted.value == entry.name.value && used.admission.value == named)
            .and_then(|used| used.confirmed.as_ref())
        else {
            return Some(format!(
                "{at}, admitted by a use of the recovery key nobody confirmed"
            ));
        };
        at = &confirmed.by.value;
    }
}

/// Refused where the entry `entry` of `list`, admitted `by: recovery`, is not
/// the recovery key's admission -- over the entry as it was admitted,
/// `first`, signed by the recovery key that recorded its use, one that may
/// sign it -- or no use of it is recorded for them: naming them, their key,
/// on a day their key was made by, and this admission by its digest.
///
/// # Errors
///
/// [`Error`] at the admission's `by` where the project has no recovery key or
/// no use for them, at its `signature` where the signature is not the key's.
pub fn admitted(
    path: &str,
    recovery: Option<&Recovery>,
    (entry, first, appointment): (
        &Administrator,
        &administrator::Administrator,
        &administrator::Appointment,
    ),
    admission: &Admission,
) -> Result<(), Error> {
    let Some(recovery) = recovery else {
        return Err(invalid(
            path,
            at(&admission.by),
            "administrators.admitted.by",
            (
                "an admission by the recovery key, in a project with none",
                "an administrator of the list",
            ),
            format!("{:?}", admission.by.value),
            "`atomos key create recovery` makes the project's recovery key, and `atomos admin \
             add --recovery` admits with it",
        ));
    };
    let keys = held(path, recovery)?;
    let signature = armoured(
        path,
        &admission.signature,
        "administrators.admitted.signature",
    )?;
    let (fingerprint, named) = (first.key.fingerprint(), signature.digest());
    let found = uses(path, recovery)?
        .into_iter()
        .enumerate()
        .find(|(_, (used, _))| {
            used.admitted == entry.name.value
                && used.fingerprint == fingerprint
                && used.admission == named
                && first.created <= used.on
        });
    let Some((index, (_, recorded))) = found else {
        return Err(invalid(
            path,
            at(&admission.by),
            "administrators.admitted.by",
            (
                "an admission by the recovery key with no use of it recorded",
                "a use under `recovery.used` naming them, their key and this admission, on a day \
                 their key was made by",
            ),
            format!("{} ({fingerprint})", entry.name.value),
            "`atomos admin add --recovery` admits and records the use at once; an admission \
             without its record was written by hand, and is none",
        ));
    };
    (if signature.signer() == recorded.signer() {
        signer(&keys, &signature, index).and_then(|key| key.admits(first, appointment, &signature))
    } else {
        Err(administrator::Error::Signer {
            fingerprint: signature.signer().fingerprint(),
        })
    })
    .map_err(|error| {
        invalid(
            path,
            at(&admission.signature),
            "administrators.admitted.signature",
            (
                "not the recovery key's signature over this entry",
                "the signature `atomos admin add --recovery` wrote",
            ),
            atomos_error::said(&error),
            "an entry changed after it was admitted is admitted again, by an administrator, with \
             `atomos admin add`",
        )
    })
}

/// What every command that reads the project says of its recovery key on
/// `today`: each use no administrator has confirmed, a warning naming the
/// day, whom it admitted and their key.
///
/// # Errors
///
/// [`Error`] at a day of the block that has not come: a key made, a use or a
/// replacement dated ahead is written by hand.
pub fn notices(
    path: &str,
    (recovery, list): (Option<&Recovery>, &[Administrator]),
    today: Day,
) -> Result<Vec<Warning>, Error> {
    let Some(recovery) = recovery else {
        return Ok(Vec::new());
    };
    let days = recovery
        .rotated
        .iter()
        .flat_map(|rotated| {
            [
                (&rotated.created, "recovery.rotated.created"),
                (&rotated.replaced, "recovery.rotated.replaced"),
            ]
        })
        .chain([(&recovery.created, "recovery.created")])
        .chain(
            recovery
                .used
                .iter()
                .map(|used| (&used.on, "recovery.used.on")),
        );
    for (field, name) in days {
        let said = day(path, field, name)?;
        if said > today {
            return Err(invalid(
                path,
                at(field),
                name,
                ("a day that has not come", "today or a day before"),
                format!("{said}, and today is {today}"),
                "atomos writes the day it acts on; a day ahead is written by hand, and refused",
            ));
        }
    }
    Ok(recovery
        .used
        .iter()
        .filter(|used| used.confirmed.is_none())
        .map(|used| {
            let anyone = list.iter().any(|entry| {
                dependent(recovery, list, &used.admitted.value, &entry.name.value).is_none()
            });
            let how = if anyone {
                format!(
                    "Said until another administrator confirms it, signing the use and why \
                     it was right: `atomos admin confirm {} --because <why>`",
                    used.admitted.value
                )
            } else {
                "No administrator can confirm it yet: each one's admission leads back \
                 through it, or through another use nobody confirmed. It can be confirmed \
                 once an administrator admitted independently of it signs"
                    .to_owned()
            };
            Warning::new(
                &warnings::RECOVERY_KEY_USED,
                format!(
                    "the recovery key was used on {}: it admitted {}, whose key is {}. {how}",
                    used.on.value, used.admitted.value, used.fingerprint.value
                ),
            )
            .at("recovery.used.on", at(&used.on))
        })
        .collect())
}

/// What the project says now that its emergency sheet says too: its name,
/// its domain where it names one, and its root's fingerprint where the
/// root is there to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Now<'a> {
    /// The project's name.
    pub name: &'a str,
    /// The project's domain; none where it names none.
    pub domain: Option<&'a str>,
    /// The fingerprint of the project's root; none where it is not made, or
    /// not read here.
    pub root: Option<&'a str>,
}

/// The print `printed` of the emergency sheet as the record its
/// signature is over.
///
/// # Errors
///
/// [`Error`] at its `on`, where it is no day.
fn print_record(path: &str, printed: &Printed) -> Result<administrator::Sheet, Error> {
    Ok(administrator::Sheet {
        key: printed.key.value.clone(),
        on: day(path, &printed.on, "recovery.printed.on")?,
        name: printed.name.value.clone(),
        domain: printed.domain.as_ref().map(|domain| domain.value.clone()),
        root: printed.root.as_ref().map(|root| root.value.clone()),
    })
}

/// The print `printed` of the emergency sheet as the record its signature
/// is over, and the signature, where both read: none where a field does
/// not.
fn sheet_of(path: &str, printed: &Printed) -> Option<(administrator::Sheet, Signature)> {
    Some((
        print_record(path, printed).ok()?,
        Signature::read(&printed.signature.value).ok()?,
    ))
}

atomos_error::error! {
    /// Why a print of the emergency sheet is not taken.
    #[derive(Debug)]
    enum Untaken {
        /// Its record or its signature does not read.
        #[error("its record does not read")]
        Unread,
        /// Who printed it is no administrator of the list who holds `full`.
        #[error(transparent)]
        Printer(Error),
        /// Their key did not sign it as it stands.
        #[error(transparent)]
        Unsigned(administrator::Error),
    }
}

/// The print `print` of the emergency sheet as the record its signature
/// is over, where it is taken: its record reads, its printer is an
/// administrator of `list` who holds `full`, and their key signed it.
///
/// # Errors
///
/// [`Untaken`], why it is not.
fn judged(
    path: &str,
    print: &Printed,
    list: &[Administrator],
) -> Result<administrator::Sheet, Untaken> {
    let signer = administrator_named(
        path,
        list,
        (&print.by, "recovery.printed.by"),
        "an administrator who holds `full` prints the sheet",
    );
    match (sheet_of(path, print), signer) {
        (Some((sheet, signature)), Ok(signer)) => sheet
            .is_signed(&signature, &signer)
            .map(|()| sheet)
            .map_err(Untaken::Unsigned),
        (None, _) => Err(Untaken::Unread),
        (_, Err(error)) => Err(Untaken::Printer(error)),
    }
}

/// The print `printed` of the emergency sheet as the record its signature
/// is over, where `list` takes it as [`outdated`] judges it -- its record
/// reads and an administrator who holds `full` signed it -- and none where
/// it does not: what a renewal of its printer's key signs again, so that a
/// record edited or written by hand is never certified by the new key, and
/// stays said as not taken.
#[must_use]
pub fn taken(
    path: &str,
    printed: &Printed,
    list: &[Administrator],
) -> Option<administrator::Sheet> {
    judged(path, printed, list).ok()
}

/// The finding of the emergency sheet of `recovery` against the project
/// as it is `now` (roadmap M18.28), an operational event said by every
/// command that reads a machine of the project, as a use of the key is:
/// none where no sheet of the current key was printed; else the last print
/// of the current key, where it is not taken -- not signed by an
/// administrator of `list` who holds `full` -- or where it says another
/// name or domain than the project, or another root than the one read. A
/// root the sheet does not say, as one printed before the first build made
/// it, is nothing it says wrong: a sheet of the same words printed again,
/// and a warning for one that names no root where one is read, wait for
/// roadmap M18.66.
///
/// # Errors
///
/// [`Error`] at the recovery key's own fields, where one is not what it
/// says.
pub fn outdated(
    path: &str,
    (recovery, list): (Option<&Recovery>, &[Administrator]),
    now: Now<'_>,
) -> Result<Option<Warning>, Error> {
    let Some(recovery) = recovery else {
        return Ok(None);
    };
    let current = read(path, recovery)?.key.fingerprint();
    let Some(print) = recovery
        .printed
        .iter()
        .rev()
        .find(|printed| printed.key.value == current)
    else {
        return Ok(None);
    };
    let said = judged(path, print, list);
    let differs = match &said {
        Ok(sheet) => [
            (sheet.name != now.name).then(|| format!("the name {}", sheet.name)),
            (sheet.domain.as_deref() != now.domain).then(|| {
                sheet.domain.as_ref().map_or_else(
                    || "no domain".to_owned(),
                    |domain| format!("the domain {domain}"),
                )
            }),
            sheet
                .root
                .as_deref()
                .zip(now.root)
                .filter(|(was, is)| was != is)
                .map(|(was, _)| format!("the root {was}")),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>(),
        Err(_) => Vec::new(),
    };
    let what = match said {
        Err(why) => format!(
            "the emergency sheet printed on {} by {} is not taken: {}",
            print.on.value,
            print.by.value,
            atomos_error::said(&why)
        ),
        Ok(_) if differs.is_empty() => return Ok(None),
        Ok(sheet) => format!(
            "the emergency sheet printed on {} by {} says {}, and the project is {}{}{}",
            sheet.on,
            print.by.value,
            differs.join(" and "),
            now.name,
            now.domain
                .map_or_else(String::new, |domain| format!(" at {domain}")),
            now.root
                .map_or_else(String::new, |root| format!(" under the root {root}")),
        ),
    };
    Ok(Some(
        Warning::new(
            &warnings::EMERGENCY_SHEET_OUTDATED,
            format!(
                "{what}. Whoever holds the paper on the day it is needed is misled by it: an \
                 administrator who holds `full` prints a new one with `atomos key rotate recovery \
                 --blank-sheet-output <file>`, writes the new words in by hand, and destroys \
                 the old paper"
            ),
        )
        .at("recovery.printed.on", at(&print.on)),
    ))
}

#[cfg(test)]
mod tests {
    use atomos_testkit::withheld::{Pasted, pasted};
    use atomos_vault::administrator::rights::Grants;
    use atomos_vault::administrator::{
        Administrator, Appointment, Confirmation, PrivateKey, Recovery, RecoveryKey, RecoveryUse,
        Rotation, Sheet, Signature, covered,
    };

    use super::{Now, notices, outdated, read, taken};
    use crate::project::Project;

    const YEAR: (&str, &str) = ("2026-12-12", "2027-12-12");

    /// `text`, each line indented by `spaces`.
    fn indented(text: &str, spaces: usize) -> String {
        let indent = " ".repeat(spaces);
        text.lines()
            .flat_map(|line| [indent.as_str(), line, "\n"])
            .collect()
    }

    /// The record of `name`, whose key is `key`, for the year.
    fn record_of(name: &str, key: &PrivateKey) -> Administrator {
        Administrator {
            name: name.to_owned(),
            key: key.public().expect("public"),
            created: YEAR.0.parse().expect("a day"),
            expires: YEAR.1.parse().expect("a day"),
        }
    }

    /// The admission of `name`, whose key is `key`, by `signer`: Ed25519
    /// signs alike every time, so this is the one the entry holds.
    fn admission(name: &str, key: &PrivateKey, signer: &PrivateKey) -> Signature {
        let owner = Appointment {
            mail: format!("{name}@example.org"),
            external: false,
            rights: Grants::full(),
        };
        record_of(name, key)
            .admitted_by(signer, &owner)
            .expect("signed")
    }

    /// The entry of `name`, whose key is `key`, admitted by `by` -- a name and
    /// the key that signs -- where it is.
    fn entry(name: &str, key: &PrivateKey, by: Option<(&str, &PrivateKey)>) -> String {
        let record = record_of(name, key);
        let listed = format!(
            "  - name: {name}\n    mail: {name}@example.org\n    key: {}\n    created: {}\n    \
             expires: {}\n",
            record.key, YEAR.0, YEAR.1
        );
        let Some((by, signer)) = by else {
            return listed;
        };
        format!(
            "{listed}    rights:\n      - right: full\n    admitted:\n      by: {by}\n      \
             signature: |\n{}",
            indented(&admission(name, key, signer).to_string(), 8)
        )
    }

    /// The entry of `name`, whose key is `key`, admitted by ada, whose key is
    /// `ada`, to `diagnostics` alone.
    fn diagnosing(name: &str, key: &PrivateKey, ada: &PrivateKey) -> String {
        use atomos_vault::administrator::rights::{Grant, Right, Scope};
        let appointment = Appointment {
            mail: format!("{name}@example.org"),
            external: false,
            rights: Grants::new(vec![Grant {
                right: Right::Diagnostics,
                scope: Scope::Project,
            }])
            .expect("granted"),
        };
        let signature = record_of(name, key)
            .admitted_by(ada, &appointment)
            .expect("signed");
        format!(
            "  - name: {name}\n    mail: {name}@example.org\n    key: {}\n    created: {}\n    \
             expires: {}\n    rights:\n      - right: diagnostics\n    admitted:\n      by: \
             ada\n      signature: |\n{}",
            record_of(name, key).key,
            YEAR.0,
            YEAR.1,
            indented(&signature.to_string(), 8)
        )
    }

    /// One use, `on`, admitting `name` with the key whose fingerprint is
    /// `fingerprint` by the admission whose digest is `admitted`, signed by
    /// `signer`: the record and its signature.
    fn use_by(
        on: &str,
        (name, fingerprint, admitted): (&str, &str, &str),
        signer: &RecoveryKey,
    ) -> (RecoveryUse, Signature) {
        let record = RecoveryUse {
            on: on.parse().expect("a day"),
            admitted: name.to_owned(),
            fingerprint: fingerprint.to_owned(),
            admission: admitted.to_owned(),
        };
        let signature = record.signed_with(signer).expect("signed");
        (record, signature)
    }

    /// The use `(record, signature)` as the file writes it, confirmed by
    /// who, with which key, and why, where it is.
    fn written(
        (record, signature): &(RecoveryUse, Signature),
        confirmed: Option<(&str, &PrivateKey, &str)>,
    ) -> String {
        let mut out = format!(
            "    - on: {}\n      admitted: {}\n      fingerprint: {}\n      admission: {}\n      \
             signature: |\n{}",
            record.on,
            record.admitted,
            record.fingerprint,
            record.admission,
            indented(&signature.to_string(), 8)
        );
        if let Some((by, key, because)) = confirmed {
            let signed = Confirmation {
                used: record.clone(),
                because: because.to_owned(),
            }
            .signed_by(key)
            .expect("signed");
            out = format!(
                "{out}      confirmed:\n        by: {by}\n        because: {because}\n        \
                 signature: |\n{}",
                indented(&signed.to_string(), 10)
            );
        }
        out
    }

    /// The key `key`, made `created`, as the file's record of it.
    fn recovery_of(key: &RecoveryKey, created: &str) -> Recovery {
        Recovery {
            key: key.public().expect("public"),
            created: created.parse().expect("a day"),
            scope: "office".to_owned(),
        }
    }

    /// The block of `key`, made `created`, vouched for by `made` -- a name
    /// and the key that signs -- with `uses` and `rotated`.
    fn block(
        (key, created): (&RecoveryKey, &str),
        made: (&str, &PrivateKey),
        uses: &[String],
        rotated: &str,
    ) -> String {
        let record = recovery_of(key, created);
        let signature = record.made_by(made.1).expect("signed").to_string();
        let mut out = format!(
            "recovery:\n  key: {}\n  created: {created}\n  scope: office\n  made:\n    by: {}\n    \
             signature: |\n{}",
            record.key,
            made.0,
            indented(&signature, 6)
        );
        if !uses.is_empty() {
            out.push_str("  used:\n");
            out.push_str(&uses.concat());
        }
        out.push_str(rotated);
        out
    }

    /// The `rotated` list of one key, `old` made `created`, replaced by `new`
    /// on `replaced`, covering `uses`, signed by `by` -- a name and the key
    /// that signs.
    fn rotated(
        (old, created): (&RecoveryKey, &str),
        (new, replaced): (&RecoveryKey, &str),
        uses: &[(RecoveryUse, Signature)],
        by: (&str, &PrivateKey),
    ) -> String {
        let rotation = Rotation {
            replaced: recovery_of(old, created),
            by: recovery_of(new, replaced),
            uses: uses.len(),
            covers: covered(uses),
        };
        let signature = rotation.signed_by(by.1).expect("signed");
        format!(
            "  rotated:\n    - key: {}\n      created: {created}\n      scope: office\n      \
             replaced: {replaced}\n      uses: {}\n      by: {}\n      signature: |\n{}",
            rotation.replaced.key,
            uses.len(),
            by.0,
            indented(&signature.to_string(), 8)
        )
    }

    fn project(entries: &[String], recovery: &str) -> Result<Project, crate::error::Error> {
        crate::project::read(
            "atomos.project.yaml",
            &format!(
                "name: office\nsites:\n  - name: office\n    timezone: Europe/Berlin\nmachines:\n  \
                 - name: gw\n    instances: one\nadministrators:\n{}{recovery}",
                entries.concat()
            ),
        )
    }

    fn refused(entries: &[String], recovery: &str) -> String {
        project(entries, recovery).expect_err("refused").to_string()
    }

    /// A new recovery key of the project `office`, its words dropped.
    fn recovery_key() -> RecoveryKey {
        use atomos_recovery::{Ceremony, Event, Language, Ledger, Outcome, ProjectRecoveryKey};

        /// A project's record that holds no recovery key yet.
        struct Unheld;

        impl Ledger<ProjectRecoveryKey> for Unheld {
            fn rooted(&self) -> bool {
                false
            }

            fn record(&mut self, _: Event<ProjectRecoveryKey>) {}
        }

        let first = atomos_recovery::Unrooted::of(&Unheld).expect("no key yet");
        let mut ceremony = Ceremony::begin(&first, Language::English).expect("randomness");
        ceremony.show(std::time::Duration::ZERO);
        let paper = ceremony
            .presentation(atomos_recovery::Surface::Terminal, "office")
            .expect("a terminal")
            .rows_text();
        ceremony
            .written(std::time::Duration::from_secs(1))
            .expect("drawn");
        let Outcome::Confirmed(confirmed) =
            ceremony.confirm(paper.expose_secret(), std::time::Duration::from_secs(2))
        else {
            panic!("typed back from the paper");
        };
        RecoveryKey::committed(&confirmed.commit().0, "office").expect("a key")
    }

    /// Ada, the first; carl, whom she admitted; the recovery key she vouched
    /// for; and bert, whom it admitted, his use recorded.
    struct Recovered {
        ada: PrivateKey,
        bert: PrivateKey,
        carl: PrivateKey,
        key: RecoveryKey,
    }

    impl Recovered {
        fn new() -> Self {
            Self {
                ada: PrivateKey::generate().expect("a key"),
                bert: PrivateKey::generate().expect("a key"),
                carl: PrivateKey::generate().expect("a key"),
                key: recovery_key(),
            }
        }

        fn fingerprint(&self) -> String {
            self.bert.public().expect("public").fingerprint()
        }

        /// The entries, bert admitted by `by`, a recovery key.
        fn entries_by(&self, by: &RecoveryKey) -> Vec<String> {
            vec![
                entry("ada", &self.ada, Some(("ada", &self.ada))),
                entry("bert", &self.bert, Some(("recovery", by.key()))),
                entry("carl", &self.carl, Some(("ada", &self.ada))),
            ]
        }

        fn entries(&self) -> Vec<String> {
            self.entries_by(&self.key)
        }

        /// Bert's use on `on`, signed by `by`, his admission by `by` too.
        fn use_by(&self, on: &str, by: &RecoveryKey) -> (RecoveryUse, Signature) {
            let admitted = admission("bert", &self.bert, by.key()).digest();
            use_by(on, ("bert", &self.fingerprint(), &admitted), by)
        }

        fn bert_s(&self) -> (RecoveryUse, Signature) {
            self.use_by("2027-01-10", &self.key)
        }

        fn block(&self, uses: &[String]) -> String {
            block((&self.key, YEAR.0), ("ada", &self.ada), uses, "")
        }
    }

    #[test]
    fn an_administrator_admitted_by_the_recovery_key_reads_and_the_use_is_said_until_confirmed() {
        let it = Recovered::new();
        let read_project =
            project(&it.entries(), &it.block(&[written(&it.bert_s(), None)])).expect("it reads");
        let recovery = read_project.recovery.as_ref().expect("a recovery key");
        assert_eq!(
            read("atomos.project.yaml", recovery).expect("read").key,
            it.key.public().expect("public")
        );
        let today = "2027-02-01".parse().expect("a day");
        let said = notices(
            "atomos.project.yaml",
            (Some(recovery), &read_project.administrators),
            today,
        )
        .expect("said");
        assert_eq!(said.len(), 1);
        assert_eq!(said[0].id(), "recovery-key-used");
        assert!(
            said[0].text.contains("used on 2027-01-10")
                && said[0].text.contains("admitted bert")
                && said[0].text.contains(&it.fingerprint()),
            "{}",
            said[0].text
        );
        assert_eq!(
            said[0].at.as_ref().map(|(field, _)| field.as_str()),
            Some("recovery.used.on")
        );

        // Confirmed by an administrator other than bert, signed, it is
        // said no more; a project without one says nothing.
        let confirmed = written(
            &it.bert_s(),
            Some(("carl", &it.carl, "ada was away, and bert had to act")),
        );
        let read_project = project(&it.entries(), &it.block(&[confirmed])).expect("it reads");
        assert_eq!(
            notices(
                "atomos.project.yaml",
                (read_project.recovery.as_ref(), &read_project.administrators),
                today
            )
            .expect("said")
            .len(),
            0
        );
        assert_eq!(
            notices("atomos.project.yaml", (None, &[]), today)
                .expect("said")
                .len(),
            0
        );
        let admitted = crate::schema::administrators::admitted(
            "atomos.project.yaml",
            &read_project.administrators,
        );
        assert_eq!(admitted.len(), 3);
    }

    /// The print `sheet` of the emergency sheet, by `by` -- a name and the
    /// key that signs -- as the file's `printed` writes it.
    fn printed(sheet: &Sheet, (by, signer): (&str, &PrivateKey)) -> String {
        let field = |name: &str, value: Option<&str>| {
            value.map_or_else(String::new, |value| format!("      {name}: {value}\n"))
        };
        let signature = sheet.signed_by(signer).expect("signed").to_string();
        format!(
            "    - on: {}\n      by: {by}\n      key: {}\n      name: {}\n{}{}      signature: \
             |\n{}",
            sheet.on,
            sheet.key,
            sheet.name,
            field("domain", sheet.domain.as_deref()),
            field("root", sheet.root.as_deref()),
            indented(&signature, 8)
        )
    }

    /// A sheet of the project `office` at `office.example` under the root
    /// `AB:CD`, of `it`'s key, printed on 2027-01-05.
    fn office_sheet(it: &Recovered) -> Sheet {
        Sheet {
            key: it.key.public().expect("public").fingerprint(),
            on: "2027-01-05".parse().expect("a day"),
            name: "office".to_owned(),
            domain: Some("office.example".to_owned()),
            root: Some("AB:CD".to_owned()),
        }
    }

    /// The project of `it` whose recovery key's sheet was printed as
    /// `prints` say.
    fn with_prints(it: &Recovered, prints: &[String]) -> Project {
        let block = format!(
            "{}  printed:\n{}",
            it.block(&[written(&it.bert_s(), None)]),
            prints.concat()
        );
        project(&it.entries(), &block).expect("it reads")
    }

    /// What `read` says of its sheet, the project being `now`.
    fn sheet_said(read: &Project, now: Now<'_>) -> Option<crate::warnings::Warning> {
        outdated(
            "atomos.project.yaml",
            (read.recovery.as_ref(), &read.administrators),
            now,
        )
        .expect("read")
    }

    /// The project `office` at `office.example` under the root `AB:CD`.
    const NOW: Now<'static> = Now {
        name: "office",
        domain: Some("office.example"),
        root: Some("AB:CD"),
    };

    /// Verifies: REQ-STATUS-40. Technique: partition. Oracle: specification.
    #[test]
    fn the_last_sheet_of_the_key_is_said_outdated_where_the_project_says_otherwise() {
        // Oracle: roadmap M18.28 -- a stale sheet is reported -- and the
        // coordinator's ruling 1 of 2026-12-31: a warning of `validate`,
        // `build` and `test`, worded as `recovery-key-used` is.
        let it = Recovered::new();
        let sheet = office_sheet(&it);
        let read_project = with_prints(&it, &[printed(&sheet, ("ada", &it.ada))]);
        assert_eq!(sheet_said(&read_project, NOW), None);
        // A root not read here, or one the sheet does not say, as before the
        // first build made it, is nothing the sheet says wrong.
        assert_eq!(sheet_said(&read_project, Now { root: None, ..NOW }), None);
        let rootless = Sheet {
            root: None,
            ..sheet.clone()
        };
        assert_eq!(
            sheet_said(
                &with_prints(&it, &[printed(&rootless, ("ada", &it.ada))]),
                NOW
            ),
            None
        );
        // Another domain, another root or another name: said, at the print.
        let moved = sheet_said(
            &read_project,
            Now {
                domain: Some("example.org"),
                root: Some("EF:01"),
                ..NOW
            },
        )
        .expect("said");
        assert_eq!(moved.id(), "emergency-sheet-outdated");
        assert!(
            moved.text.starts_with(
                "the emergency sheet printed on 2027-01-05 by ada says the domain \
                 office.example and the root AB:CD, and the project is office at example.org \
                 under the root EF:01. "
            ) && moved
                .text
                .contains("`atomos key rotate recovery --blank-sheet-output <file>`"),
            "{}",
            moved.text
        );
        assert_eq!(
            moved.at.as_ref().map(|(field, _)| field.as_str()),
            Some("recovery.printed.on")
        );
        let renamed = sheet_said(
            &read_project,
            Now {
                name: "home",
                ..NOW
            },
        )
        .expect("said");
        assert!(
            renamed.text.contains("says the name office,"),
            "{}",
            renamed.text
        );
        let undomained = sheet_said(
            &read_project,
            Now {
                domain: None,
                ..NOW
            },
        )
        .expect("said");
        assert!(
            undomained
                .text
                .contains("says the domain office.example, and the project is office under"),
            "{}",
            undomained.text
        );
        // A sheet that names no domain, the project one since.
        let no_domain = Sheet {
            domain: None,
            ..sheet.clone()
        };
        let domained = sheet_said(
            &with_prints(&it, &[printed(&no_domain, ("ada", &it.ada))]),
            NOW,
        )
        .expect("said");
        assert!(
            domained
                .text
                .contains("says no domain, and the project is office at office.example"),
            "{}",
            domained.text
        );
    }

    /// Verifies: REQ-STATUS-40. Technique: partition. Oracle: specification.
    #[test]
    fn only_the_last_print_of_the_current_key_signed_by_an_owner_is_the_sheet() {
        let it = Recovered::new();
        let sheet = office_sheet(&it);
        // The last print is the one judged: one after, as the project is,
        // answers one before that is not.
        let older = Sheet {
            on: "2027-01-02".parse().expect("a day"),
            name: "old".to_owned(),
            ..sheet.clone()
        };
        let read_project = with_prints(
            &it,
            &[
                printed(&older, ("ada", &it.ada)),
                printed(&sheet, ("ada", &it.ada)),
            ],
        );
        assert_eq!(sheet_said(&read_project, NOW), None);
        // A print of a key the project holds no more is no sheet of it.
        let other = Sheet {
            key: "SHA256:another".to_owned(),
            name: "old".to_owned(),
            ..sheet.clone()
        };
        assert_eq!(
            sheet_said(&with_prints(&it, &[printed(&other, ("ada", &it.ada))]), NOW),
            None
        );
        // A print nobody of the list signed, or one by an administrator who
        // is no owner of the list, is not taken: said as such.
        let forged = sheet_said(
            &with_prints(&it, &[printed(&sheet, ("ada", &it.carl))]),
            NOW,
        )
        .expect("said");
        assert!(
            forged
                .text
                .starts_with("the emergency sheet printed on 2027-01-05 by ada is not taken: "),
            "{}",
            forged.text
        );
        let unlisted = sheet_said(
            &with_prints(&it, &[printed(&sheet, ("dora", &it.carl))]),
            NOW,
        )
        .expect("said");
        assert!(
            unlisted.text.contains("by dora is not taken: "),
            "{}",
            unlisted.text
        );
        // A project without a recovery key says nothing of a sheet.
        assert_eq!(
            outdated("atomos.project.yaml", (None, &[]), NOW).expect("read"),
            None
        );
    }

    /// Verifies: REQ-STATUS-40. Technique: partition. Oracle: specification.
    #[test]
    fn a_print_is_taken_only_as_its_printer_signed_it() {
        // Oracle: decision 0060 as amended 2026-12-31: a renewal signs again
        // only the prints its printer signed, so a record edited or written
        // by hand stays not taken.
        let it = Recovered::new();
        let sheet = office_sheet(&it);
        let print = |read: &Project| {
            let recovery = read.recovery.as_ref().expect("a recovery key");
            taken(
                "atomos.project.yaml",
                &recovery.printed[0],
                &read.administrators,
            )
        };
        let signed = with_prints(&it, &[printed(&sheet, ("ada", &it.ada))]);
        assert_eq!(print(&signed), Some(sheet.clone()));
        // Its name edited by hand after ada signed it.
        let edited = printed(&sheet, ("ada", &it.ada)).replace("name: office", "name: moved");
        assert_eq!(print(&with_prints(&it, &[edited])), None);
        // Written in her name, signed by another key.
        assert_eq!(
            print(&with_prints(&it, &[printed(&sheet, ("ada", &it.carl))])),
            None
        );
        // Its day mangled: it does not read, and is not taken.
        let mangled = printed(&sheet, ("ada", &it.ada)).replace("on: 2027-01-05", "on: someday");
        assert_eq!(print(&with_prints(&it, &[mangled])), None);
    }

    #[test]
    fn an_administrator_admitted_by_the_recovery_key_admits_another_with_no_first_among_them() {
        let it = Recovered::new();
        let entries = [
            entry("bert", &it.bert, Some(("recovery", it.key.key()))),
            entry("carl", &it.carl, Some(("bert", &it.bert))),
            entry("ada", &it.ada, None),
        ];
        let recovery = block(
            (&it.key, YEAR.0),
            ("bert", &it.bert),
            &[written(&it.bert_s(), None)],
            "",
        );
        project(&entries, &recovery).expect("it reads");
    }

    #[test]
    fn a_forged_admission_by_the_recovery_key_is_refused_at_its_field() {
        let it = Recovered::new();
        let eve = recovery_key();
        let bert_s = written(&it.bert_s(), None);

        // Signed by another key than the project's recovery key: no use
        // names that admission.
        let said = refused(
            &it.entries_by(&eve),
            &it.block(std::slice::from_ref(&bert_s)),
        );
        assert!(
            said.contains("administrators.admitted.by") && said.contains("no use of it recorded"),
            "{said}"
        );
        // A use that names it, signed by the project's key, while eve's key
        // signed the admission.
        let named = admission("bert", &it.bert, eve.key()).digest();
        let mixed = written(
            &use_by("2027-01-10", ("bert", &it.fingerprint(), &named), &it.key),
            None,
        );
        let said = refused(&it.entries_by(&eve), &it.block(&[mixed]));
        assert!(
            said.contains("administrators.admitted.signature")
                && said.contains("not the recovery key's signature"),
            "{said}"
        );

        // An entry changed after the recovery key admitted it.
        let mut changed = it.entries();
        changed[1] = changed[1].replace("expires: 2027-12-12", "expires: 2027-06-12");
        let said = refused(&changed, &it.block(std::slice::from_ref(&bert_s)));
        assert!(said.contains("administrators.admitted.signature"), "{said}");
        // An admission that is no signature.
        let mut unread = it.entries();
        unread[1] = unread[1].replace("BEGIN SSH SIGNATURE", "BEGIN NOTHING");
        let said = refused(&unread, &it.block(std::slice::from_ref(&bert_s)));
        assert!(
            said.contains("administrators.admitted.signature") && said.contains("not a signature"),
            "{said}"
        );

        // No use recorded for it, one for another key, or one on a day
        // before bert's key was made.
        let said = refused(&it.entries(), &it.block(&[]));
        assert!(said.contains("no use of it recorded"), "{said}");
        let other = written(
            &use_by(
                "2027-01-10",
                ("bert", "SHA256:another", "SHA256:x"),
                &it.key,
            ),
            None,
        );
        let said = refused(&it.entries(), &it.block(&[other]));
        assert!(said.contains("no use of it recorded"), "{said}");
        let early = written(&it.use_by("2026-12-12", &it.key), None);
        project(&it.entries(), &it.block(&[early])).expect("the day bert's key was made");
        let before = written(&it.use_by("2026-12-11", &it.key), None);
        let said = refused(&it.entries(), &it.block(&[before]));
        assert!(said.contains("no use of it recorded"), "{said}");

        // In a project with no recovery key at all.
        let said = refused(&it.entries(), "");
        assert!(
            said.contains("administrators.admitted.by") && said.contains("in a project with none"),
            "{said}"
        );

        // An administrator named as the recovery key's admissions are.
        let said = refused(
            &[entry("recovery", &it.ada, Some(("recovery", &it.ada)))],
            "",
        );
        assert!(
            said.contains("administrators.name") && said.contains("name the person otherwise"),
            "{said}"
        );
    }

    #[test]
    fn a_recovery_key_nobody_admitted_vouched_for_is_refused_at_made() {
        let it = Recovered::new();
        let entries = [entry("ada", &it.ada, Some(("ada", &it.ada)))];
        // By somebody the list does not admit, or by no name at all.
        let nobody = block((&it.key, YEAR.0), ("eve", &it.ada), &[], "");
        let said = refused(&entries, &nobody);
        assert!(
            said.contains("recovery.made.by") && said.contains("\"eve\""),
            "{said}"
        );
        let said = refused(
            &entries,
            &block((&it.key, YEAR.0), ("Eve!", &it.ada), &[], ""),
        );
        assert!(said.contains("recovery.made.by"), "{said}");
        let asked = [entries[0].clone(), entry("bert", &it.bert, None)];
        let said = refused(
            &asked,
            &block((&it.key, YEAR.0), ("bert", &it.bert), &[], ""),
        );
        assert!(said.contains("recovery.made.by"), "{said}");
        // By an administrator the list admits to a right short of `full`:
        // the recovery key admits to every right, so it is an owner's
        // (decision 0096).
        let scoped = [entries[0].clone(), diagnosing("carl", &it.bert, &it.ada)];
        let said = refused(
            &scoped,
            &block((&it.key, YEAR.0), ("carl", &it.bert), &[], ""),
        );
        assert!(
            said.contains("recovery.made.by")
                && said.contains("an administrator who holds no `full`")
                && said.contains("\"carl\""),
            "{said}"
        );
        // Signed by another key, or over another day.
        let said = refused(
            &entries,
            &block((&it.key, YEAR.0), ("ada", &it.bert), &[], ""),
        );
        assert!(said.contains("recovery.made.signature"), "{said}");
        let moved = block((&it.key, YEAR.0), ("ada", &it.ada), &[], "")
            .replace("created: 2026-12-12", "created: 2026-12-13");
        let said = refused(&entries, &moved);
        assert!(said.contains("recovery.made.signature"), "{said}");
        // A key that is none, or a day that is none.
        let said = refused(
            &entries,
            &it.block(&[]).replace("key: ssh-ed25519", "key: ssh-rsa"),
        );
        assert!(said.contains("recovery.key"), "{said}");
        let said = refused(
            &entries,
            &it.block(&[])
                .replace("created: 2026-12-12", "created: 2026-02-30"),
        );
        assert!(
            said.contains("recovery.created") && said.contains("not a date"),
            "{said}"
        );
        // Another scope than the one vouched for, or none at all.
        let said = refused(
            &entries,
            &it.block(&[])
                .replace("  scope: office\n", "  scope: home\n"),
        );
        assert!(said.contains("recovery.made.signature"), "{said}");
        let said = refused(
            &entries,
            &it.block(&[]).replace("  scope: office\n", "  scope: ''\n"),
        );
        assert!(
            said.contains("recovery.scope") && said.contains("not a scope"),
            "{said}"
        );
    }

    #[test]
    fn a_recovery_key_that_is_an_administrator_s_or_held_twice_is_refused() {
        let it = Recovered::new();
        let entries = [entry("ada", &it.ada, Some(("ada", &it.ada)))];
        let record = Recovery {
            key: it.ada.public().expect("public"),
            created: YEAR.0.parse().expect("a day"),
            scope: "office".to_owned(),
        };
        let signature = record.made_by(&it.ada).expect("signed").to_string();
        let own = format!(
            "recovery:\n  key: {}\n  created: {}\n  scope: office\n  made:\n    by: ada\n    \
             signature: |\n{}",
            record.key,
            YEAR.0,
            indented(&signature, 6)
        );
        let said = refused(&entries, &own);
        assert!(
            said.contains("recovery.key") && said.contains("an administrator's"),
            "{said}"
        );
        // The key replaced by itself, rightly signed: held twice.
        let twice = rotated(
            (&it.key, "2026-06-01"),
            (&it.key, YEAR.0),
            &[],
            ("ada", &it.ada),
        );
        let said = refused(&entries, &(it.block(&[]) + &twice));
        assert!(
            said.contains("recovery.key") && said.contains("held twice"),
            "{said}"
        );
    }

    #[test]
    fn a_rotated_key_nobody_signed_for_admits_nobody() {
        // The attack: eve writes a "rotated" key of her own into the file,
        // covering a use that admits her, and admits herself with it.
        let it = Recovered::new();
        let eve_key = recovery_key();
        let eve_s = it.use_by("2026-12-12", &eve_key);
        let entries = it.entries_by(&eve_key);
        let uses = [written(&eve_s, None)];
        // Signed by eve's own recovery key, by an administrator's key under
        // another's name, or by nobody the list admits: each refused.
        for (by, field) in [
            (("ada", eve_key.key()), "recovery.rotated.signature"),
            (("ada", &it.bert), "recovery.rotated.signature"),
            (("eve", &it.ada), "recovery.rotated.by"),
            (("Eve!", &it.ada), "recovery.rotated.by"),
        ] {
            let forged = rotated(
                (&eve_key, "2026-06-01"),
                (&it.key, YEAR.0),
                std::slice::from_ref(&eve_s),
                by,
            );
            let said = refused(&entries, &(it.block(&uses) + &forged));
            assert!(said.contains(field), "{field}: {said}");
        }
        // Signed by ada over no use, the uses field raised by hand: the
        // signature covers none.
        let honest = rotated(
            (&eve_key, "2026-06-01"),
            (&it.key, YEAR.0),
            &[],
            ("ada", &it.ada),
        );
        let said = refused(
            &entries,
            &(it.block(&uses) + &honest.replace("uses: 0", "uses: 1")),
        );
        assert!(said.contains("recovery.rotated.signature"), "{said}");
        // And a key ada replaced covering no use signs nothing taken.
        let said = refused(&entries, &(it.block(&uses) + &honest));
        assert!(
            said.contains("administrators.admitted.signature")
                && said.contains("past what its replacement covers"),
            "{said}"
        );
    }

    #[test]
    fn a_key_replaced_signs_only_what_its_replacement_covers_whatever_day_it_says() {
        let it = Recovered::new();
        let old = recovery_key();
        // bert admitted by the old key, his use covered by the replacement.
        let bert_s = it.use_by("2026-12-12", &old);
        let replaced = rotated(
            (&old, "2026-06-01"),
            (&it.key, YEAR.0),
            std::slice::from_ref(&bert_s),
            ("ada", &it.ada),
        );
        let entries = it.entries_by(&old);
        let read_project = project(&entries, &(it.block(&[written(&bert_s, None)]) + &replaced))
            .expect("it reads");
        assert_eq!(
            notices(
                "atomos.project.yaml",
                (read_project.recovery.as_ref(), &read_project.administrators),
                YEAR.0.parse().expect("a day")
            )
            .expect("said")
            .len(),
            1
        );

        // The attack: the old paper, leaked, admits dave with a use dated
        // before the day it was replaced.
        let dave = PrivateKey::generate().expect("a key");
        let dave_admitted = admission("dave", &dave, old.key()).digest();
        let dave_s = use_by(
            "2026-12-12",
            (
                "dave",
                &dave.public().expect("public").fingerprint(),
                &dave_admitted,
            ),
            &old,
        );
        let mut with_dave = entries.clone();
        with_dave.push(entry("dave", &dave, Some(("recovery", old.key()))));
        let said = refused(
            &with_dave,
            &(it.block(&[written(&bert_s, None), written(&dave_s, None)]) + &replaced),
        );
        assert!(said.contains("past what its replacement covers"), "{said}");
        // Its use alone, without an admission, is refused at its own field.
        let said = refused(
            &entries,
            &(it.block(&[written(&bert_s, None), written(&dave_s, None)]) + &replaced),
        );
        assert!(
            said.contains("recovery.used.signature")
                && said.contains("past what its replacement covers"),
            "{said}"
        );
        // Put in front of the covered one, it takes its place in what was
        // covered, and bert's own admission falls out of it.
        let said = refused(
            &with_dave,
            &(it.block(&[written(&dave_s, None), written(&bert_s, None)]) + &replaced),
        );
        assert!(
            said.contains("administrators.admitted.signature") && said.contains("this is use 2"),
            "{said}"
        );
    }

    #[test]
    fn a_replacement_s_days_and_uses_are_its_own_and_in_order() {
        let it = Recovered::new();
        let (first, second) = (recovery_key(), recovery_key());
        let entries = it.entries();
        let uses = [written(&it.bert_s(), None)];
        let one = rotated(
            (&first, "2026-06-01"),
            (&it.key, YEAR.0),
            &[],
            ("ada", &it.ada),
        );
        project(&entries, &(it.block(&uses) + &one)).expect("it reads");
        for (from, to, field) in [
            (
                "replaced: 2026-12-12",
                "replaced: 2026-12-01",
                "recovery.rotated.replaced",
            ),
            (
                "replaced: 2026-12-12",
                "replaced: never",
                "recovery.rotated.replaced",
            ),
            (
                "created: 2026-06-01",
                "created: once",
                "recovery.rotated.created",
            ),
            ("key: ssh-ed25519", "key: ssh-rsa", "recovery.rotated.key"),
            ("uses: 0", "uses: 2", "recovery.rotated.uses"),
            ("scope: office", "scope: ''", "recovery.rotated.scope"),
            // The scope the key replaced was derived under is signed with
            // the replacement.
            ("scope: office", "scope: home", "recovery.rotated.signature"),
        ] {
            let said = refused(&entries, &(it.block(&uses) + &one.replace(from, to)));
            assert!(said.contains(field), "{field}: {said}");
        }
        // A key made after the one it was replaced by.
        let late = rotated(
            (&first, "2027-06-01"),
            (&it.key, YEAR.0),
            &[],
            ("ada", &it.ada),
        );
        let said = refused(&entries, &(it.block(&uses) + &late));
        assert!(said.contains("recovery.rotated.replaced"), "{said}");
        // Two replacements, the second covering fewer than the first.
        let bert_s = it.use_by("2026-12-12", &first);
        let covering = rotated(
            (&first, "2026-06-01"),
            (&second, "2026-11-15"),
            std::slice::from_ref(&bert_s),
            ("ada", &it.ada),
        );
        let fewer = rotated(
            (&second, "2026-11-15"),
            (&it.key, YEAR.0),
            &[],
            ("ada", &it.ada),
        )
        .replace("  rotated:\n", "");
        let said = refused(
            &it.entries_by(&first),
            &(it.block(&[written(&bert_s, None)]) + &covering + &fewer),
        );
        assert!(
            said.contains("recovery.rotated.uses") && said.contains("after 1 covered before"),
            "{said}"
        );
    }

    /// Verifies: REQ-CONFIG-734. Technique: partition -- the one partition
    /// of pasted secrets (`atomos_testkit::withheld::pasted`): an OpenSSH
    /// key, a PKCS #8 key, an age identity and a token of each form among
    /// words, each on one line and as a block. Oracle: specification -- the
    /// reason of a confirmation is a field of text, refused at it by the
    /// secret's kind before its signature is asked -- and differential: a
    /// twin of the secret, of its kind and length and every byte of its
    /// body other, is refused in the same words.
    #[test]
    fn a_secret_in_a_confirmation_s_reason_is_refused_by_its_kind() {
        let it = Recovered::new();
        let entries = it.entries();
        let bert_s = it.bert_s();
        let cases = pasted();
        let mut refusals = 0;
        for Pasted {
            lines,
            twin,
            kind,
            part,
            ..
        } in &cases
        {
            let ways: [fn(&[String]) -> String; 2] = [
                |lines: &[String]| format!("{:?}", lines.join(" ")),
                |lines: &[String]| {
                    let block: Vec<String> = lines
                        .iter()
                        .map(|line| format!("\n          {line}"))
                        .collect();
                    format!("|{}", block.concat())
                },
            ];
            // A token too is pasted both ways here: a reason's block is
            // read whole, whatever its lines hold.
            for way in ways {
                let said = |lines: &[String]| {
                    let because = way(lines);
                    refused(
                        &entries,
                        &it.block(&[written(&bert_s, Some(("carl", &it.carl, &because)))]),
                    )
                };
                let one = said(lines);
                assert!(
                    one.contains("recovery.used.confirmed.because: this holds a")
                        && one.contains(kind)
                        && !one.contains(part.as_str()),
                    "{kind}: {one}"
                );
                assert_eq!(one, said(twin), "{kind}");
                refusals += 1;
            }
        }
        assert_eq!(refusals, 2 * (3 + 7));
    }

    #[test]
    fn an_confirmation_is_a_signed_word_of_another_administrator() {
        let it = Recovered::new();
        let entries = it.entries();
        let bert_s = it.bert_s();
        let rightly = written(&bert_s, Some(("carl", &it.carl, "ada left")));
        project(&entries, &it.block(std::slice::from_ref(&rightly))).expect("it reads");
        let eve = PrivateKey::generate().expect("a key");
        for (confirmation, field, said_also) in [
            // The attack: written by hand, under carl's name.
            (
                rightly.replace("because: ada left", "because: nothing to see here"),
                "recovery.used.confirmed.signature",
                "",
            ),
            (
                written(&bert_s, Some(("carl", &eve, "ada left"))),
                "recovery.used.confirmed.signature",
                "",
            ),
            // bert, whom the use admitted, vouching for himself.
            (
                written(&bert_s, Some(("bert", &it.bert, "I needed it"))),
                "recovery.used.confirmed.by",
                "bert, whom the use admitted",
            ),
            (
                written(&bert_s, Some(("eve", &eve, "ada left"))),
                "recovery.used.confirmed.by",
                "nobody the list admits",
            ),
            (
                written(&bert_s, Some(("Carl!", &it.carl, "ada left"))),
                "recovery.used.confirmed.by",
                "",
            ),
            (
                written(&bert_s, Some(("carl", &it.carl, "\"  \""))),
                "recovery.used.confirmed.because",
                "no reason",
            ),
            (
                written(&bert_s, Some(("carl", &it.carl, "\"one\\ntwo\""))),
                "recovery.used.confirmed.because",
                "more than a line",
            ),
        ] {
            let said = refused(&entries, &it.block(&[confirmation]));
            assert!(
                said.contains(field) && said.contains(said_also),
                "{field}: {said}"
            );
        }
    }

    #[test]
    fn an_confirmation_counts_only_from_an_administrator_admitted_independently_of_the_use() {
        let it = Recovered::new();
        let [dora, erin, fritz, gus] =
            std::array::from_fn(|_| PrivateKey::generate().expect("a key"));
        let bert_s = it.bert_s();
        let use_of = |name: &str, key: &PrivateKey| {
            use_by(
                "2027-01-11",
                (
                    name,
                    &key.public().expect("public").fingerprint(),
                    &admission(name, key, it.key.key()).digest(),
                ),
                &it.key,
            )
        };
        let (erin_s, gus_s) = (use_of("erin", &erin), use_of("gus", &gus));
        let mut entries = it.entries();
        entries.extend([
            entry("dora", &dora, Some(("bert", &it.bert))),
            entry("erin", &erin, Some(("recovery", it.key.key()))),
            entry("fritz", &fritz, Some(("erin", &erin))),
            entry("gus", &gus, Some(("recovery", it.key.key()))),
        ]);
        let refused_by = |uses: &[String], through: &str| {
            let said = refused(&entries, &it.block(uses));
            assert!(
                said.contains("recovery.used.confirmed.by") && said.contains(through),
                "{through}: {said}"
            );
        };
        // dora, admitted by bert whom the use admitted: his own word, by way
        // of another.
        refused_by(
            &[
                written(&bert_s, Some(("dora", &dora, "ada left"))),
                written(&erin_s, None),
                written(&gus_s, None),
            ],
            "by way of bert, whom the use admitted",
        );
        // fritz, admitted by erin, whom another use admitted that nobody
        // confirmed.
        refused_by(
            &[
                written(&bert_s, Some(("fritz", &fritz, "ada left"))),
                written(&erin_s, None),
                written(&gus_s, None),
            ],
            "erin, admitted by a use of the recovery key nobody confirmed",
        );
        // erin and gus confirming each other's use, and erin bert's: a
        // circle, refused where it comes round, not walked for ever.
        refused_by(
            &[
                written(&bert_s, Some(("erin", &erin, "ada left"))),
                written(&erin_s, Some(("gus", &gus, "ada left"))),
                written(&gus_s, Some(("erin", &erin, "ada left"))),
            ],
            "erin, whose admission comes round to itself",
        );
        // erin's use confirmed by carl, whom ada admitted: erin, and
        // fritz whom she admitted, are independent of bert's use.
        for by in [("erin", &erin), ("fritz", &fritz)] {
            let read_project = project(
                &entries,
                &it.block(&[
                    written(&bert_s, Some((by.0, by.1, "ada left"))),
                    written(&erin_s, Some(("carl", &it.carl, "ada left"))),
                    written(&gus_s, Some(("ada", &it.ada, "ada knew"))),
                ]),
            )
            .expect("it reads");
            assert_eq!(
                notices(
                    "atomos.project.yaml",
                    (read_project.recovery.as_ref(), &read_project.administrators),
                    "2027-02-01".parse().expect("a day"),
                )
                .expect("said")
                .len(),
                0
            );
        }
        // An admission whose entry is not listed, or not admitted, leads
        // back to nobody.
        let lone = super::dependent(
            project(
                &entries,
                &it.block(&[
                    written(&bert_s, None),
                    written(&erin_s, None),
                    written(&gus_s, None),
                ]),
            )
            .expect("it reads")
            .recovery
            .as_ref()
            .expect("a recovery key"),
            &[],
            "bert",
            "carl",
        );
        assert_eq!(lone.as_deref(), Some("carl, whom nobody admitted"));
    }

    #[test]
    fn only_the_first_administrator_admits_themselves() {
        // mallory, written in by hand and admitting herself: refused as the
        // list is read, and no root of anyone's admission either.
        let it = Recovered::new();
        let mallory = PrivateKey::generate().expect("a key");
        let bert_s = it.bert_s();
        let mut entries = it.entries();
        entries.push(entry("mallory", &mallory, Some(("mallory", &mallory))));
        let said = refused(
            &entries,
            &it.block(&[written(&bert_s, Some(("mallory", &mallory, "ada left")))]),
        );
        assert!(
            said.contains("admits themselves, beside the first"),
            "{said}"
        );
        // The same list as it stood before her, with carl's admission made
        // his own: walked from him, it ends at no root.
        let read_project =
            project(&it.entries(), &it.block(&[written(&bert_s, None)])).expect("it reads");
        let mut list = read_project.administrators.clone();
        let carl = list
            .iter_mut()
            .find(|entry| entry.name.value == "carl")
            .expect("carl");
        carl.admitted.as_mut().expect("admitted").by.value = "carl".to_owned();
        let recovery = read_project.recovery.as_ref().expect("a recovery key");
        assert_eq!(
            super::dependent(recovery, &list, "bert", "carl").as_deref(),
            Some("carl, who admits themselves and is not the first administrator")
        );
        assert_eq!(super::dependent(recovery, &list, "bert", "ada"), None);
    }

    #[test]
    fn a_use_nobody_can_confirm_yet_says_so_and_stays_said() {
        // Every administrator there is came by the recovery key: ada, the
        // first, is gone, and only bert and carl, whom he admitted, are left.
        let it = Recovered::new();
        let entries = [
            entry("bert", &it.bert, Some(("recovery", it.key.key()))),
            entry("carl", &it.carl, Some(("bert", &it.bert))),
        ];
        let recovery = block(
            (&it.key, YEAR.0),
            ("bert", &it.bert),
            &[written(&it.bert_s(), None)],
            "",
        );
        let read_project = project(&entries, &recovery).expect("it reads");
        let said = notices(
            "atomos.project.yaml",
            (read_project.recovery.as_ref(), &read_project.administrators),
            "2027-02-01".parse().expect("a day"),
        )
        .expect("said");
        assert_eq!(said.len(), 1);
        assert!(
            said[0].text.contains("No administrator can confirm it yet")
                && said[0]
                    .text
                    .contains("once an administrator admitted independently of it signs"),
            "{}",
            said[0].text
        );
    }

    #[test]
    fn a_use_that_is_no_record_of_the_recovery_key_is_refused_at_its_field() {
        let it = Recovered::new();
        let entries = it.entries();
        let eve = recovery_key();
        let bert_s = written(&it.bert_s(), None);
        let carl = |on: &str, signer: &RecoveryKey| {
            written(
                &use_by(on, ("carl", "SHA256:carl", "SHA256:x"), signer),
                None,
            )
        };
        for (use_written, field, said_also) in [
            (
                carl("2027-01-10", &eve),
                "recovery.used.signature",
                "no recovery key of the project's",
            ),
            (
                carl("2027-01-10", &it.key).replace("on: 2027-01-10", "on: 2027-01-11"),
                "recovery.used.signature",
                "over what it is said to be over",
            ),
            (
                carl("2026-12-01", &it.key),
                "recovery.used.signature",
                "before the recovery key was made",
            ),
            (
                carl("2027-01-10", &it.key).replace("on: 2027-01-10", "on: someday"),
                "recovery.used.on",
                "not a date",
            ),
            (
                carl("2027-01-10", &it.key).replace("BEGIN SSH SIGNATURE", "BEGIN NOTHING"),
                "recovery.used.signature",
                "not a signature",
            ),
            (
                carl("2027-01-10", &it.key).replace("fingerprint: SHA256:", "fingerprint: MD5:"),
                "recovery.used.fingerprint",
                "not a key's fingerprint",
            ),
            (
                carl("2027-01-10", &it.key).replace("admission: SHA256:", "admission: MD5:"),
                "recovery.used.admission",
                "not a digest",
            ),
            (
                carl("2027-01-10", &it.key).replace("admitted: carl", "admitted: Carl!"),
                "recovery.used.admitted",
                "",
            ),
        ] {
            let said = refused(&entries, &it.block(&[bert_s.clone(), use_written]));
            assert!(
                said.contains(field) && said.contains(said_also),
                "{field}: {said}"
            );
        }
    }

    #[test]
    fn a_day_of_the_recovery_key_that_has_not_come_is_refused() {
        let it = Recovered::new();
        let old = recovery_key();
        let replaced = rotated(
            (&old, "2026-06-01"),
            (&it.key, YEAR.0),
            &[],
            ("ada", &it.ada),
        );
        let read_project = project(
            &it.entries(),
            &(it.block(&[written(&it.bert_s(), None)]) + &replaced),
        )
        .expect("it reads");
        let recovery = read_project.recovery.as_ref();
        for (today, field) in [
            ("2026-05-31", "recovery.rotated.created"),
            ("2026-12-11", "recovery.rotated.replaced"),
            ("2027-01-09", "recovery.used.on"),
        ] {
            let said = notices(
                "atomos.project.yaml",
                (recovery, &read_project.administrators),
                today.parse().expect("a day"),
            )
            .expect_err(today)
            .to_string();
            assert!(
                said.contains(field) && said.contains("has not come"),
                "{today}: {said}"
            );
        }
        let without = project(&it.entries()[..1], &it.block(&[])).expect("it reads");
        let said = notices(
            "atomos.project.yaml",
            (without.recovery.as_ref(), &without.administrators),
            "2026-12-11".parse().expect("a day"),
        )
        .expect_err("made tomorrow")
        .to_string();
        assert!(said.contains("recovery.created"), "{said}");
    }
}
