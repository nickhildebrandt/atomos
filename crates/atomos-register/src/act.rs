// SPDX-License-Identifier: Apache-2.0

//! An act of the register (decision 0379 item 1): what it decides, about
//! which subject, by whose signatures -- a statement of the one form every
//! signed text of atomos keeps (`atomos-statement`, decision 0349 as amended
//! by onestatement), read by its one reader within its one pair of bounds.
//!
//! Its namespace is `atomos-register/<kind>`: the statement's second line,
//! and the namespace every signature over it is made in, so that no
//! signature over one kind of act, or over anything else atomos signs, is
//! one over another. Its fields name its project, a unique id and its
//! subject, then the fields its kind carries, in one order:
//!
//! ```text
//! atomos-statement
//! namespace atomos-register/admit
//! project office
//! id 6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b
//! subject device b93951205c49d8148805c940c4e1487cb08be556315f0a03fc672bf793c9a3fd
//! identity AAEACwADBHIAAAAGAAgAQwAQCAAAAAAAAQ...
//! name laptop-7
//! site berlin
//! class laptops
//! owner ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIM...
//! role endpoint
//! key 2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae
//! signature ed25519
//! -----BEGIN SSH SIGNATURE-----
//! ...
//! -----END SSH SIGNATURE-----
//! ```
//!
//! Every name an act carries -- its project, a machine's name, site and
//! class, a right's machines and sites, a kind this reader does not know --
//! follows the one grammar every name the operator gives follows
//! (`atomos_dns::name::is_name`), so that the register takes no name
//! `validate` refuses.
//!
//! | Kind | Its fields |
//! | --- | --- |
//! | `admit` | the admission: `identity`, then `name`, `site`, `class` and `owner` where it has them, `role`; where atomos Setup made it, `checkpoint` -- the register's checkpoint it was made against, its size and root (decision 0379 item 16) -- and the device's lines up to its quote ([`crate::device`]); a `key` line for each key bound to it; and last, where Setup made it, its quote's two lines |
//! | `supersede` | `supersedes` and the identity id it replaces, then the admission |
//! | `lock`, `unlock`, `revoke`, `lift`, `wipe`, `suspend`, `release`, `removal` | none: the subject is the whole of it -- but a key's lock and unlock, which carry `digest` and the key's SHA-256, its identity |
//! | `grant` | `person` and the person's opaque id, `key` and the administrator's key, the public halves of the keys their seed makes (decision 0452, R2-2) -- `signing` and the composite signing key's `SubjectPublicKeyInfo` in base64, `recipient` and the HPKE recipient key in base64, `login` and the SSH login key -- `expires` and the day the key expires on (Q-389), and a `right` line for each right granted ([`Rights`]) |
//! | `renewal` | `replaces` and the identity id of the key it replaces, then the grant's lines: the same person's renewed key, which the replaced key's removal goes with in this one act |
//! | `recovery` | `key` and the project's recovery key (Q-384), which the register names from its founding and at every replacement |
//! | `scope` | a `right` line for each right the administrator holds from now |
//! | any other name | its fields, kept as they are, each value at most [`VALUE`] bytes: a kind this reader does not know, which takes effect only under `full` (decision 0379 item 3) |
//!
//! A `right` line whose right, or whose kind of scope, this reader does not
//! know -- a right of a later catalogue, a kind of scope other than
//! `machines` and `sites` -- is read all the same where it keeps the line's form: kept by its
//! words ([`Unknown`]), so that the act is the same bytes and its signatures
//! hold, and held nowhere -- it gives nothing, and the act's other rights
//! and every other entry of the register are read (decision 0379 item 3 as
//! the coordinator ruled on finding unknownright-1, 2026-12-29). A line
//! that is not in that form, or that breaks a rule of the catalogue this
//! reader can judge -- a right twice, `full` narrowed or beside any other
//! line, whether this reader knows its right or not (decision 0096, which
//! every catalogue keeps) -- is refused as ever. Reading is narrow; writing is exact: a
//! version writes only the rights it knows, and its writer logs no act
//! carrying one it does not ([`crate::kept::Kept::offer`]).
//!
//! Persons' names and mail are never in an act: a person is an opaque id,
//! the Identity user's, so that two keys of one person are known as one
//! person's (D-20261224-1353) and nobody's name is.

use std::collections::BTreeSet;
use std::fmt;

use atomos_brake::kept::NAME;
use atomos_cryptography::base64;
use atomos_cryptography::identity::Public as Seeded;
use atomos_dns::name::is_name;
use atomos_statement::{Field, Malformed, Namespace, Statement, Unsigned};
use atomos_vault::administrator::rights::{Grant, Grants, Right, Scope};
use atomos_vault::administrator::{self, Day, PrivateKey, PublicKey, Schemed};

use crate::checkpoint::Head;
use crate::device::{self, Device, Endorsement};
use crate::identity::{Id, Subject};

/// The ledger's part of every act's namespace, `atomos-register/<kind>`.
pub const LEDGER: &str = "atomos-register";

/// The most keys an admission binds.
pub const KEYS: usize = 16;

/// The most bytes of a subject's public identity: an RSA-4096 endorsement
/// key's public area is about 600, so this holds every TPM's.
pub const IDENTITY: usize = 4096;

/// The most fields of a kind this reader does not know.
pub const FIELDS: usize = 32;

/// The longest value of a field of a kind this reader does not know.
pub const VALUE: usize = 1024;

/// The most `right` lines a grant, a renewal or a scope carries: room for a
/// later catalogue's rights beside the five this one has, as a register
/// written by a later version is read by every earlier one, and bounded as
/// the fields of a kind this reader does not know are ([`FIELDS`]).
pub const RIGHTS: usize = 32;

/// The most machines or sites one right names.
pub const PLACES: usize = 256;

/// The domain the digest an admission's quote is over is named in
/// ([`Act::quoted`]).
pub const QUOTED: &str = "atomos register admission quote";

/// What an admission's `checkpoint` field is, as a refusal names it: the
/// field an admission made in Setup has before its device's part.
const CHECKPOINT: &str = "the register's checkpoint it was made against, `checkpoint <size> <64 \
                          hexadecimal digits>`";

/// The line of the statement its first field is on: after the form's line
/// and the namespace's.
const FIRST_FIELD: usize = 3;

/// What an act decides.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// A subject admitted, from its `enrol`-signed admission.
    Admit,
    /// A subject admitted anew in place of another: a reinstallation of the
    /// same TPM, a renewed key.
    Supersede,
    /// A subject locked: reversible.
    Lock,
    /// A lock ended.
    Unlock,
    /// A subject revoked: final until lifted.
    Revoke,
    /// A revoke ended.
    Lift,
    /// A wipe of a locked machine ordered: an order the register logs.
    Wipe,
    /// An administrator's key or a plane instance suspended.
    Suspend,
    /// A suspension ended.
    Release,
    /// An administrator's key granted rights.
    Grant,
    /// An administrator's rights changed.
    Scope,
    /// An administrator's key removed.
    Removal,
    /// An administrator's key renewed: the same person's new key granted
    /// and the old one removed, in one act (Q-389).
    Renewal,
    /// The project's recovery key named: at the register's founding, and in
    /// place of the one before (Q-384).
    Recovery,
    /// A kind this reader does not know, by its word.
    Unknown(String),
}

impl Kind {
    /// Every kind this reader knows, in the catalogue's order.
    pub const KNOWN: [Self; 14] = [
        Self::Admit,
        Self::Supersede,
        Self::Lock,
        Self::Unlock,
        Self::Revoke,
        Self::Lift,
        Self::Wipe,
        Self::Suspend,
        Self::Release,
        Self::Grant,
        Self::Scope,
        Self::Removal,
        Self::Renewal,
        Self::Recovery,
    ];

    /// The word an act writes it with.
    #[must_use]
    pub fn word(&self) -> &str {
        match self {
            Self::Admit => "admit",
            Self::Supersede => "supersede",
            Self::Lock => "lock",
            Self::Unlock => "unlock",
            Self::Revoke => "revoke",
            Self::Lift => "lift",
            Self::Wipe => "wipe",
            Self::Suspend => "suspend",
            Self::Release => "release",
            Self::Grant => "grant",
            Self::Scope => "scope",
            Self::Removal => "removal",
            Self::Renewal => "renewal",
            Self::Recovery => "recovery",
            Self::Unknown(word) => word,
        }
    }

    /// The kind `word` names: a known one, or one this reader does not
    /// know where `word` is a name; none where it is no name.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        Self::KNOWN
            .into_iter()
            .find(|kind| kind.word() == word)
            .or_else(|| is_name(word, NAME).then(|| Self::Unknown(word.to_owned())))
    }

    /// The namespace of an act of this kind, `atomos-register/<kind>`: its
    /// statement's, and every signature over it is made in it.
    ///
    /// # Errors
    ///
    /// [`Malformed::Namespace`] for a kind this reader does not know whose
    /// word no namespace holds, is no name, or is a known kind's: what it
    /// would write reads back as no act or as another kind.
    pub fn namespace(&self) -> Result<Namespace, Malformed> {
        let namespace = Namespace::new(LEDGER, self.word())?;
        if Self::read(self.word()).as_ref() != Some(self) {
            return Err(Malformed::Namespace {
                namespace: namespace.to_string(),
            });
        }
        Ok(namespace)
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// An act's unique id: 32 random bytes, by which it is counted once and
/// never logged twice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ActId(pub [u8; 32]);

impl ActId {
    /// A new one, from the machine's randomness.
    ///
    /// # Errors
    ///
    /// Where the machine produced none.
    pub fn new() -> Result<Self, atomos_cryptography::random::Unavailable> {
        atomos_cryptography::random::public_array().map(Self)
    }

    /// The id `written` says: 64 lowercase hexadecimal digits.
    #[must_use]
    pub fn read(written: &str) -> Option<Self> {
        atomos_hexadecimal::decode(written).ok().map(Self)
    }
}

impl fmt::Display for ActId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&atomos_hexadecimal::encode(self.0))
    }
}

/// A person, as the register knows them: an opaque id -- the Identity
/// user's -- never a name or a mail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Person(pub [u8; 16]);

impl Person {
    /// The person `written` says: 32 lowercase hexadecimal digits.
    #[must_use]
    pub fn read(written: &str) -> Option<Self> {
        atomos_hexadecimal::decode(written).ok().map(Self)
    }
}

impl fmt::Display for Person {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&atomos_hexadecimal::encode(self.0))
    }
}

/// Where a subject stands in the project's estate: what serves others, or
/// what serves a person.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    /// It serves others -- a router, a server, a plane's host: locked only
    /// by `full`, after the command line has shown what depends on it, and
    /// revoked and wiped only by four eyes.
    Infrastructure,
    /// It serves a person.
    Endpoint,
}

impl Role {
    /// The word an admission writes it with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Infrastructure => "infrastructure",
            Self::Endpoint => "endpoint",
        }
    }

    fn read(word: &str) -> Option<Self> {
        [Self::Infrastructure, Self::Endpoint]
            .into_iter()
            .find(|role| role.word() == word)
    }
}

/// What an admission says of its subject, from its `enrol`-signed act.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admission {
    /// The subject's public identity, whose id the act names: an atomos
    /// device's endorsement key's public area, a foreign device's key.
    pub identity: Vec<u8>,
    /// Its name in the project: the machine's.
    pub name: Option<String>,
    /// Its site.
    pub site: Option<String>,
    /// The project's class it is a device of.
    pub class: Option<String>,
    /// The key of its owner, who may lock it and wipe it.
    pub owner: Option<PublicKey>,
    /// What it serves.
    pub role: Role,
    /// The register's checkpoint it was made against: where atomos Setup
    /// made it, the newest certified one the installation's bundle carried
    /// (decision 0379 item 16), which the writer holds to its own log.
    pub checkpoint: Option<Head>,
    /// What atomos Setup read of the machine it admits, and proved by its
    /// TPM's quote (roadmap M8.14): only an admission made at
    /// installation carries it.
    pub device: Option<Device>,
    /// The SHA-256 of each key bound to it -- its TPM's usage keys, its
    /// `WireGuard` key -- in the order written, none twice.
    pub keys: Vec<[u8; 32]>,
}

/// A `right` line whose right, or whose kind of scope, this reader does
/// not know, by its words after `right `: the right, and the kind of its
/// scope and the names where it has one -- `administer images laptops`. It
/// is held nowhere: nothing this reader judges asks it, as nothing but
/// [`Rights::known`] reaches a question of who may do what.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unknown(String);

impl Unknown {
    /// Its words, as the act writes them after `right `.
    #[must_use]
    pub fn words(&self) -> &str {
        &self.0
    }

    /// The right it names: its first word.
    #[must_use]
    pub fn right(&self) -> &str {
        self.0.split_once(' ').map_or(&self.0, |(right, _)| right)
    }
}

impl fmt::Display for Unknown {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// One `right` line of an act, as written.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Line {
    /// A right of the catalogue on a scope this reader knows.
    Known(Grant),
    /// A right or a kind of scope this reader does not know.
    Unknown(Unknown),
}

impl Line {
    /// The word of the right it names.
    fn right(&self) -> &str {
        match self {
            Self::Known(grant) => grant.right.word(),
            Self::Unknown(unknown) => unknown.right(),
        }
    }
}

/// The rights a grant, a renewal or a scope writes: each `right` line in
/// the order written, and of them the rights this reader knows as the
/// catalogue's [`Grants`], which are all it holds. Two are the same rights
/// where their lines are the same -- a right this reader does not know by
/// its words -- so that a renewal's "the same rights" is judged alike by a
/// reader that knows every right and by one that knows fewer.
///
/// Made from [`Grants`] alone, which hold only rights this version knows,
/// and read from an act: a version writes no right it does not know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rights {
    lines: Vec<Line>,
    known: Grants,
}

impl From<Grants> for Rights {
    fn from(known: Grants) -> Self {
        Self {
            lines: known.iter().cloned().map(Line::Known).collect(),
            known,
        }
    }
}

impl Rights {
    /// What it grants that this reader knows: what every question of who
    /// may do what asks.
    #[must_use]
    pub const fn known(&self) -> &Grants {
        &self.known
    }

    /// Each line it carries that this reader does not know, in order.
    pub fn unknown(&self) -> impl Iterator<Item = &Unknown> {
        self.lines.iter().filter_map(|line| match line {
            Line::Known(_) => None,
            Line::Unknown(unknown) => Some(unknown),
        })
    }
}

/// What an act carries beyond its subject, by its kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    /// Nothing: a lock, an unlock, a revoke, a lift, a wipe, a suspension,
    /// a release, a removal.
    Bare,
    /// An admission.
    Admission(Admission),
    /// An admission in place of the subject `supersedes`.
    Supersession {
        /// The identity it replaces.
        supersedes: Id,
        /// The new admission.
        admission: Admission,
    },
    /// An administrator's key granted rights.
    Grant {
        /// Whose key it is.
        person: Person,
        /// The key.
        key: PublicKey,
        /// The public halves of the keys the person's seed makes (decision
        /// 0452): their composite signing key, HPKE recipient key and SSH
        /// login key -- what the register binds to the person (R2-2).
        seeded: Seeded,
        /// The day it expires on: it signs until the day before (Q-389).
        expires: Day,
        /// What it holds.
        rights: Rights,
    },
    /// An administrator's key renewed: `key` granted in place of the key
    /// `replaces`, which is removed with it.
    Renewal {
        /// The key it replaces.
        replaces: Id,
        /// Whose key it is.
        person: Person,
        /// The new key.
        key: PublicKey,
        /// The public halves of the keys the person's seed makes.
        seeded: Seeded,
        /// The day the new key expires on.
        expires: Day,
        /// What it holds.
        rights: Rights,
    },
    /// The project's recovery key.
    Recovery(PublicKey),
    /// An administrator's rights from now.
    Scope(Rights),
    /// A kind this reader does not know: its fields as written, each key
    /// and value.
    Fields(Vec<(String, String)>),
    /// A key's lock or unlock: the key's SHA-256, its public identity
    /// (the coordinator's L2 on simpler-r30, 2026-12-30).
    Digest([u8; 32]),
}

impl Body {
    /// The rights it grants, where it is a grant, a renewal or a scope.
    #[must_use]
    pub const fn rights(&self) -> Option<&Rights> {
        match self {
            Self::Grant { rights, .. } | Self::Renewal { rights, .. } | Self::Scope(rights) => {
                Some(rights)
            }
            Self::Bare
            | Self::Admission(_)
            | Self::Supersession { .. }
            | Self::Recovery(_)
            | Self::Fields(_)
            | Self::Digest(_) => None,
        }
    }
}

/// An act: what it decides, about whom.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Act {
    /// The project it is of.
    pub project: String,
    /// What it decides.
    pub kind: Kind,
    /// Its unique id.
    pub id: ActId,
    /// What its subject is.
    pub subject: Subject,
    /// Its subject's identity id.
    pub about: Id,
    /// What it carries beyond them.
    pub body: Body,
}

impl Act {
    /// The statement it is, as it is signed: its kind's namespace and its
    /// fields, each in its one way of being written.
    ///
    /// # Errors
    ///
    /// [`Malformed`] for a value no statement holds.
    pub fn statement(&self) -> Result<Statement, Malformed> {
        self.written(Quote::Written)
    }

    /// What the quote of an admission made in atomos Setup is over, its
    /// `qualifyingData`: the digest of its statement written without its
    /// quote's two fields (roadmap M8.14) -- every other line of the act. Of
    /// an act that carries no device's part, which nothing quotes, the
    /// digest of its whole statement.
    ///
    /// # Errors
    ///
    /// [`Malformed`] for a value no statement holds.
    pub fn quoted(&self) -> Result<[u8; 32], Malformed> {
        let unquoted = self.written(Quote::Left)?;
        Ok(atomos_cryptography::digest::framed(
            QUOTED,
            &[&unquoted.bytes()],
        ))
    }

    /// Its statement, its admission's quote written or left out.
    fn written(&self, quote: Quote) -> Result<Statement, Malformed> {
        let mut fields = Written::default();
        fields.put("project", &self.project)?;
        fields.put("id", self.id)?;
        fields.put("subject", format_args!("{} {}", self.subject, self.about))?;
        match &self.body {
            Body::Bare => {}
            Body::Admission(admission) => admitted(&mut fields, admission, quote)?,
            Body::Supersession {
                supersedes,
                admission,
            } => {
                fields.put("supersedes", supersedes)?;
                admitted(&mut fields, admission, quote)?;
            }
            Body::Grant {
                person,
                key,
                seeded,
                expires,
                rights,
            } => {
                fields.put("person", person)?;
                fields.put("key", key)?;
                seeded_fields(&mut fields, seeded)?;
                fields.put("expires", expires)?;
                granted(&mut fields, rights)?;
            }
            Body::Renewal {
                replaces,
                person,
                key,
                seeded,
                expires,
                rights,
            } => {
                fields.put("replaces", replaces)?;
                fields.put("person", person)?;
                fields.put("key", key)?;
                seeded_fields(&mut fields, seeded)?;
                fields.put("expires", expires)?;
                granted(&mut fields, rights)?;
            }
            Body::Recovery(key) => fields.put("key", key)?,
            Body::Scope(rights) => granted(&mut fields, rights)?,
            Body::Fields(written) => {
                for (key, value) in written {
                    fields.put(key, value)?;
                }
            }
            Body::Digest(digest) => fields.put("digest", atomos_hexadecimal::encode(digest))?,
        }
        Ok(Statement::new(self.kind.namespace()?, fields.0))
    }

    /// It, signed with `key`: its first signature.
    ///
    /// # Errors
    ///
    /// The form's one refusal of a kind it does not sign
    /// ([`atomos_statement::Unsigned`]): [`Unsigned::Form`] for a value no
    /// statement holds -- a name, a kind's word or a field of a kind this
    /// reader does not know -- and [`Unsigned::Key`] for what the key could
    /// not do. Whether the register reads it is [`read`]'s to say: what
    /// hands an act on reads it back first.
    pub fn signed(self, key: &PrivateKey) -> Result<Signed, Unsigned> {
        let signed = atomos_statement::Signed::of(self.statement(), key)?;
        Ok(Signed { act: self, signed })
    }

    /// It, as `key` would sign it, no signature made: what a rehearsal
    /// judges.
    #[must_use]
    pub fn proposed(self, key: PublicKey) -> Proposed {
        Proposed {
            act: self,
            signers: vec![key],
        }
    }
}

/// An act's fields as it writes them, in order.
#[derive(Debug, Default)]
pub(crate) struct Written(Vec<Field>);

impl Written {
    /// The field `key` holding `value`, written after the ones before.
    pub(crate) fn put(&mut self, key: &str, value: impl fmt::Display) -> Result<(), Malformed> {
        self.0.push(Field::new(key, &value.to_string())?);
        Ok(())
    }
}

/// Whether an admission's quote is written: what is signed has it, and
/// what the quote itself covers ([`Act::quoted`]) does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Quote {
    /// Its quote's fields written.
    Written,
    /// Its quote's fields left out.
    Left,
}

/// An admission's fields.
fn admitted(fields: &mut Written, admission: &Admission, quote: Quote) -> Result<(), Malformed> {
    fields.put("identity", base64::encode(&admission.identity))?;
    for (key, value) in [
        ("name", &admission.name),
        ("site", &admission.site),
        ("class", &admission.class),
    ] {
        if let Some(value) = value {
            fields.put(key, value)?;
        }
    }
    if let Some(owner) = &admission.owner {
        fields.put("owner", owner)?;
    }
    fields.put("role", admission.role.word())?;
    if let Some(head) = &admission.checkpoint {
        fields.put("checkpoint", head)?;
    }
    if let Some(device) = &admission.device {
        device.unquoted(fields)?;
    }
    for key in &admission.keys {
        fields.put("key", atomos_hexadecimal::encode(key))?;
    }
    if let (Some(device), Quote::Written) = (&admission.device, quote) {
        device.quoted(fields)?;
    }
    Ok(())
}

/// The fields of `seeded` in a grant or a renewal: `signing`, `recipient`
/// and `login`, each in its one writing.
fn seeded_fields(fields: &mut Written, seeded: &Seeded) -> Result<(), Malformed> {
    let [signing, recipient, login] = seeded.written();
    fields.put("signing", signing)?;
    fields.put("recipient", recipient)?;
    fields.put("login", login)
}

/// A grant's `right` fields, in the order written: a right this reader
/// does not know by its words.
fn granted(fields: &mut Written, rights: &Rights) -> Result<(), Malformed> {
    for line in &rights.lines {
        let grant = match line {
            Line::Known(grant) => grant,
            Line::Unknown(unknown) => {
                fields.put("right", unknown)?;
                continue;
            }
        };
        let mut value = grant.right.word().to_owned();
        let (kind, names) = match &grant.scope {
            Scope::Project => (None, None),
            Scope::Machines(names) => (Some("machines"), Some(names)),
            Scope::Sites(names) => (Some("sites"), Some(names)),
        };
        if let (Some(kind), Some(names)) = (kind, names) {
            value.push(' ');
            value.push_str(kind);
            for name in names {
                value.push(' ');
                value.push_str(name);
            }
        }
        fields.put("right", value)?;
    }
    Ok(())
}

/// An act and its signatures, as written and read: the act, and the
/// statement of the one form it is, signed.
#[derive(Debug, Clone)]
pub struct Signed {
    /// What it decides.
    act: Act,
    /// Its statement and the signatures over it, in the order made.
    signed: atomos_statement::Signed,
}

impl Signed {
    /// What it decides.
    #[must_use]
    pub fn act(&self) -> &Act {
        &self.act
    }

    /// The signatures over its statement, in the order made.
    #[must_use]
    pub fn signatures(&self) -> &[Schemed] {
        self.signed.signatures()
    }

    /// The statement it is, and its signatures.
    #[must_use]
    pub fn statement(&self) -> &atomos_statement::Signed {
        &self.signed
    }

    /// One signature more over it, with `key`: a second pair of eyes, or
    /// the recovery key.
    ///
    /// # Errors
    ///
    /// What the key could not do.
    pub fn cosign(&mut self, key: &PrivateKey) -> Result<(), administrator::Error> {
        self.signed.sign(key)
    }

    /// It written out: its statement and every signature, as [`read`] reads
    /// it.
    #[must_use]
    pub fn text(&self) -> String {
        self.signed.text()
    }

    /// It as [`read`] reads it from its text: the act every reader of a log
    /// or a bundle holds once it is handed on, so that what is judged is
    /// what is read.
    ///
    /// # Errors
    ///
    /// [`read`]'s refusal, where the act written would read as no act -- a
    /// kind or value the writer took and the reader refuses, or past the
    /// form's bounds once co-signed.
    pub fn read_back(self) -> Result<Self, Error> {
        read(self.text().as_bytes())
    }
}

/// An act and the keys that would sign it, with no signature made: what a
/// rehearsal judges -- by the rule of who signs, as though each key had
/// signed ([`crate::standing::Register::judge`]) -- and what no reader
/// reads, as it has no written form: a rehearsal asks for no passphrase and
/// signs nothing (CLI-060 of the command line's standard).
#[derive(Debug, Clone)]
pub struct Proposed {
    /// What it decides.
    pub act: Act,
    /// The keys that would sign it, in the order they would.
    pub signers: Vec<PublicKey>,
}

/// Why an act does not read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// No statement of the one form: past its bounds, its signatures or a
    /// line of it not the form's.
    #[error("the act is no signed statement of the one form")]
    Form(#[source] atomos_statement::Error),
    /// A statement of another ledger than the register's.
    #[error("the statement's namespace {namespace} is no act's, `{LEDGER}/<kind>`")]
    Ledger {
        /// Its namespace.
        namespace: String,
    },
    /// A line that is not the one expected there.
    #[error("line {line} of the act is not {expected}")]
    Line {
        /// Its number, from one.
        line: usize,
        /// What was expected there.
        expected: &'static str,
    },
}

/// The fields of an act's statement, read one after another.
struct Fields<'a> {
    fields: &'a [Field],
    /// The next field's place, from nought.
    next: usize,
}

impl<'a> Fields<'a> {
    /// The line of the statement the next field is on.
    fn line(&self) -> usize {
        self.next + FIRST_FIELD
    }

    /// The line of the statement the field taken last is on.
    fn taken(&self) -> usize {
        self.line() - 1
    }

    /// The value of the next field where its key is `key`; the field taken
    /// only then.
    fn take(&mut self, key: &str) -> Option<&'a str> {
        let field = self
            .fields
            .get(self.next)
            .filter(|field| field.key() == key)?;
        self.next += 1;
        Some(field.value())
    }

    /// The value of the next field, `key`'s, read by `read`: an error naming
    /// `expected` where it is not there or does not read.
    fn required<T>(
        &mut self,
        key: &str,
        expected: &'static str,
        read: impl FnOnce(&str) -> Option<T>,
    ) -> Result<T, Error> {
        let line = self.line();
        self.take(key)
            .and_then(read)
            .ok_or(Error::Line { line, expected })
    }

    /// The value of the next field, read by `read`, where its key is `key`:
    /// an error where it is and does not read.
    fn optional<T>(
        &mut self,
        key: &str,
        expected: &'static str,
        read: impl FnOnce(&str) -> Option<T>,
    ) -> Result<Option<T>, Error> {
        let line = self.line();
        match self.take(key) {
            None => Ok(None),
            Some(value) => read(value).map(Some).ok_or(Error::Line { line, expected }),
        }
    }

    /// The error at the next field.
    fn here(&self, expected: &'static str) -> Error {
        Error::Line {
            line: self.line(),
            expected,
        }
    }
}

/// `written` where it is a name by the one grammar.
fn named(written: &str) -> Option<String> {
    is_name(written, NAME).then(|| written.to_owned())
}

/// The bytes `written` says in base64, its one writing, at most `largest`.
fn base64_of(written: &str, largest: usize) -> Option<Vec<u8>> {
    base64::decode(written)
        .ok()
        .filter(|bytes| !bytes.is_empty() && bytes.len() <= largest)
}

/// The key `written` says, as it writes itself.
fn key_of(written: &str) -> Option<PublicKey> {
    PublicKey::read(written)
        .ok()
        .filter(|key| key.to_string() == written)
}

/// An admission's fields.
fn admission(fields: &mut Fields<'_>) -> Result<Admission, Error> {
    let identity = fields.required(
        "identity",
        "the subject's public identity, `identity <base64>`",
        |written| base64_of(written, IDENTITY),
    )?;
    let name = fields.optional("name", "its name, `name <name>`", named)?;
    let site = fields.optional("site", "its site, `site <name>`", named)?;
    let class = fields.optional("class", "its class, `class <name>`", named)?;
    let owner = fields.optional(
        "owner",
        "its owner's key, `owner ssh-ed25519 <base64>`",
        key_of,
    )?;
    let role = fields.required(
        "role",
        "what it serves, `role infrastructure` or `role endpoint`",
        Role::read,
    )?;
    let at = fields.line();
    let checkpoint = fields.optional("checkpoint", CHECKPOINT, Head::read)?;
    let device = fields
        .optional(
            "machine-id",
            "the machine's ID, `machine-id <32 hexadecimal digits>`",
            device::machine_id,
        )?
        .map(|machine| unquoted(fields, machine))
        .transpose()?;
    // An admission made in Setup is bound to the register's state it was
    // made against: its device's part never stands without the checkpoint
    // (decision 0379 item 16), which the writer then holds to its log.
    if device.is_some() && checkpoint.is_none() {
        return Err(Error::Line {
            line: at,
            expected: CHECKPOINT,
        });
    }
    let mut keys: Vec<[u8; 32]> = Vec::new();
    let expected = "a key bound to it, `key <64 hexadecimal digits>`, none twice";
    while let Some(key) = fields.optional("key", expected, |text| {
        atomos_hexadecimal::decode(text).ok()
    })? {
        if keys.contains(&key) || keys.len() == KEYS {
            return Err(Error::Line {
                line: fields.taken(),
                expected,
            });
        }
        keys.push(key);
    }
    let device = device.map(|device| quote(fields, device)).transpose()?;
    Ok(Admission {
        identity,
        name,
        site,
        class,
        owner,
        role,
        checkpoint,
        device,
        keys,
    })
}

/// A device's fields after its `machine-id`, up to its quote's.
fn unquoted(fields: &mut Fields<'_>, machine: [u8; 16]) -> Result<Device, Error> {
    let certified = fields.required(
        "endorsement",
        "how its endorsement key was read, `endorsement certified` or `endorsement unverified`",
        |written| match written {
            "certified" => Some(true),
            "unverified" => Some(false),
            _ => None,
        },
    )?;
    let endorsement = if certified {
        let expected = "a certificate of its endorsement key's chain, `certificate <base64>`, \
                        one to four";
        let mut chain = Vec::new();
        while let Some(certificate) = fields.optional("certificate", expected, device::part)? {
            if chain.len() == device::CHAIN {
                return Err(Error::Line {
                    line: fields.taken(),
                    expected,
                });
            }
            chain.push(certificate);
        }
        if chain.is_empty() {
            return Err(fields.here(expected));
        }
        Endorsement::Certified(chain)
    } else {
        Endorsement::Unverified
    };
    let (handle, storage) = fields.required(
        "srk",
        "its storage root key, `srk <8 hexadecimal digits> <base64>`",
        device::storage,
    )?;
    let attestation =
        fields.required("lak", "its attestation key, `lak <base64>`", device::part)?;
    let under = fields.required(
        "under",
        "the administrator's key it is signed under, `under <64 hexadecimal digits>`",
        Id::read,
    )?;
    let escrow = fields.required(
        "escrow",
        "its escrow's digest, `escrow <64 hexadecimal digits>`",
        device::digest,
    )?;
    let unlock = fields.required(
        "unlock",
        "its unlock key's fingerprint, `unlock <64 hexadecimal digits>`",
        device::digest,
    )?;
    Ok(Device {
        machine,
        endorsement,
        handle,
        storage,
        attestation,
        under,
        escrow,
        unlock,
        quote: Vec::new(),
        signature: Vec::new(),
    })
}

/// A device's quote's fields, after the keys bound to it.
fn quote(fields: &mut Fields<'_>, device: Device) -> Result<Device, Error> {
    let quote = fields.required("quote", "Setup's quote, `quote <base64>`", device::part)?;
    let signature = fields.required(
        "quote-signature",
        "its signature, `quote-signature <base64>`",
        device::part,
    )?;
    Ok(Device {
        quote,
        signature,
        ..device
    })
}

/// The `right` line `written` says after `right `: a right of the catalogue
/// on the whole project, or on the machines or sites it names; a line of
/// that form whose right or kind of scope this reader does not know, by its
/// words; none where it is not of that form -- a word that is no name, a
/// kind of scope with no names, names twice or out of their order.
fn line_of(written: &str) -> Option<Line> {
    let mut words = written.split(' ');
    let right = words.next().filter(|right| is_name(right, NAME))?;
    let scope = match words.next() {
        None => Some(Scope::Project),
        Some(kind) => {
            let mut names = BTreeSet::new();
            let mut listed = Vec::new();
            for name in words {
                if !is_name(name, NAME) || names.len() == PLACES {
                    return None;
                }
                names.insert(name.to_owned());
                listed.push(name);
            }
            // Each once, in their order: the one writing.
            if !is_name(kind, NAME)
                || names.is_empty()
                || !names.iter().map(String::as_str).eq(listed)
            {
                return None;
            }
            match kind {
                "machines" => Some(Scope::Machines(names)),
                "sites" => Some(Scope::Sites(names)),
                _ => None,
            }
        }
    };
    Some(match (Right::read(right), scope) {
        (Some(right), Some(scope)) => Line::Known(Grant { right, scope }),
        _ => Line::Unknown(Unknown(written.to_owned())),
    })
}

/// A grant's `right` fields: one at least, and at most [`RIGHTS`]; each
/// right once; the rights this reader knows in the catalogue's order and
/// held to its rules -- none on nothing, `full` on the whole project and
/// alone, beside no other line, known or not (decision 0096, which every
/// catalogue keeps, so that every reader refuses it alike) -- and the lines
/// it does not know wherever they stand among them, as a later catalogue
/// orders its own.
fn rights(fields: &mut Fields<'_>) -> Result<Rights, Error> {
    let expected = "a right, `right <right>` and `machines` or `sites` and their names, one at \
                    least, each once and in the catalogue's order";
    let first = fields.line();
    let mut written = Vec::new();
    while let Some(line) = fields.optional("right", expected, line_of)? {
        if written.len() == RIGHTS {
            return Err(Error::Line {
                line: fields.taken(),
                expected,
            });
        }
        written.push(line);
    }
    let refused = || Error::Line {
        line: first,
        expected,
    };
    let known = Grants::new(
        written
            .iter()
            .filter_map(|line| match line {
                Line::Known(grant) => Some(grant.clone()),
                Line::Unknown(_) => None,
            })
            .collect(),
    )
    .map_err(|_| refused())?;
    // Each right this reader knows, whatever its scope, in the catalogue's
    // order; `full` on the whole project and the one line.
    let catalogued: Vec<Right> = written
        .iter()
        .filter_map(|line| Right::read(line.right()))
        .collect();
    let mut unknown = BTreeSet::new();
    let once = written
        .iter()
        .map(Line::right)
        .filter(|right| Right::read(right).is_none())
        .all(|right| unknown.insert(right));
    if written.is_empty()
        || !once
        || !catalogued.is_sorted_by(|before, after| before < after)
        || (catalogued.contains(&Right::Full) && (written.len() > 1 || !known.is_full()))
    {
        return Err(refused());
    }
    Ok(Rights {
        lines: written,
        known,
    })
}

/// A grant's fields and a renewal's after `replaces`: the person, the key,
/// the public halves of the person's seed's keys, the day it expires on,
/// its rights.
fn granting(fields: &mut Fields<'_>) -> Result<Granting, Error> {
    let person = fields.required(
        "person",
        "the person, `person <32 hexadecimal digits>`",
        Person::read,
    )?;
    let key = fields.required(
        "key",
        "the administrator's key, `key ssh-ed25519 <base64>`",
        key_of,
    )?;
    let signing = fields.required(
        "signing",
        "the composite signing key, `signing <base64 SubjectPublicKeyInfo>`",
        |written| atomos_cryptography::signature::PublicKey::read_text(written).ok(),
    )?;
    let recipient = fields.required(
        "recipient",
        "the HPKE recipient key, `recipient <base64>`",
        |written| {
            base64_of(written, atomos_cryptography::hpke::PUBLIC_KEY)
                .and_then(|bytes| atomos_cryptography::hpke::PublicKey::read(&bytes).ok())
        },
    )?;
    let login = fields.required(
        "login",
        "the SSH login key, `login ssh-ed25519 <base64>`",
        key_of,
    )?;
    let seeded = Seeded {
        signing,
        recipient,
        login: *login.raw(),
    };
    let expires = fields.required(
        "expires",
        "the day the key expires on, `expires <YYYY-MM-DD>`",
        |written| {
            written
                .parse::<Day>()
                .ok()
                .filter(|day| day.to_string() == written)
        },
    )?;
    Ok(Granting {
        person,
        key,
        seeded,
        expires,
        rights: rights(fields)?,
    })
}

/// What a grant's lines say, and a renewal's after `replaces`.
struct Granting {
    /// The person.
    person: Person,
    /// The administrator's key.
    key: PublicKey,
    /// The public halves of the keys the person's seed makes.
    seeded: Seeded,
    /// The day the key expires on.
    expires: Day,
    /// What it holds.
    rights: Rights,
}

/// The fields of a kind this reader does not know: every one left, each
/// value at most [`VALUE`] bytes, at most [`FIELDS`] of them.
fn unknown(fields: &mut Fields<'_>) -> Result<Vec<(String, String)>, Error> {
    let expected = "a field, `<key> <value>`, within the bounds of a kind this reader does not \
                    know";
    let mut read = Vec::new();
    while let Some(field) = fields.fields.get(fields.next) {
        if field.value().len() > VALUE || read.len() == FIELDS {
            return Err(fields.here(expected));
        }
        read.push((field.key().to_owned(), field.value().to_owned()));
        fields.next += 1;
    }
    Ok(read)
}

/// The fields an act of `kind` about a subject of `subject` carries, read
/// from `fields`.
fn body(kind: &Kind, subject: Subject, fields: &mut Fields<'_>) -> Result<Body, Error> {
    Ok(match kind {
        Kind::Admit => Body::Admission(admission(fields)?),
        Kind::Supersede => Body::Supersession {
            supersedes: fields.required(
                "supersedes",
                "the identity it replaces, `supersedes <64 hexadecimal digits>`",
                Id::read,
            )?,
            admission: admission(fields)?,
        },
        Kind::Grant => {
            let Granting {
                person,
                key,
                seeded,
                expires,
                rights,
            } = granting(fields)?;
            Body::Grant {
                person,
                key,
                seeded,
                expires,
                rights,
            }
        }
        Kind::Renewal => {
            let replaces = fields.required(
                "replaces",
                "the key it replaces, `replaces <64 hexadecimal digits>`",
                Id::read,
            )?;
            let Granting {
                person,
                key,
                seeded,
                expires,
                rights,
            } = granting(fields)?;
            Body::Renewal {
                replaces,
                person,
                key,
                seeded,
                expires,
                rights,
            }
        }
        Kind::Recovery => Body::Recovery(fields.required(
            "key",
            "the recovery key, `key ssh-ed25519 <base64>`",
            key_of,
        )?),
        Kind::Scope => Body::Scope(rights(fields)?),
        Kind::Unknown(_) => Body::Fields(unknown(fields)?),
        Kind::Lock | Kind::Unlock if subject == Subject::Key => Body::Digest(fields.required(
            "digest",
            "the key's SHA-256, `digest <64 hexadecimal digits>`",
            |written| atomos_hexadecimal::decode(written).ok(),
        )?),
        Kind::Lock
        | Kind::Unlock
        | Kind::Revoke
        | Kind::Lift
        | Kind::Wipe
        | Kind::Suspend
        | Kind::Release
        | Kind::Removal => Body::Bare,
    })
}

/// The act `statement` is: its namespace's kind, its project, id and
/// subject, and the fields its kind carries, each in its one writing and
/// within its bound, and nothing after them.
///
/// # Errors
///
/// [`Error::Ledger`] for a namespace of another ledger, and
/// [`Error::Line`] for a kind's word that is no name or a field that is not
/// the one expected there, or not in its one writing.
fn act(statement: &Statement) -> Result<Act, Error> {
    let namespace = statement.namespace();
    if namespace.ledger() != LEDGER {
        return Err(Error::Ledger {
            namespace: namespace.word().to_owned(),
        });
    }
    let kind = Kind::read(namespace.kind()).ok_or(Error::Line {
        line: FIRST_FIELD - 1,
        expected: "what it decides, `namespace atomos-register/<kind>`, its kind a name",
    })?;
    let mut fields = Fields {
        fields: statement.fields(),
        next: 0,
    };
    let project = fields.required("project", "the project's name, `project <name>`", named)?;
    let id = fields.required("id", "its id, `id <64 hexadecimal digits>`", ActId::read)?;
    let (subject, about) = fields.required(
        "subject",
        "its subject, `subject <kind> <64 hexadecimal digits>`",
        |written| {
            let (kind, id) = written.split_once(' ')?;
            Some((Subject::read(kind)?, Id::read(id)?))
        },
    )?;
    let body = body(&kind, subject, &mut fields)?;
    if fields.next < statement.fields().len() {
        return Err(fields.here("the act's end, where its signatures follow"));
    }
    Ok(Act {
        project,
        kind,
        id,
        subject,
        about,
        body,
    })
}

/// The act `bytes` hold, and its signatures: a signed statement of the one
/// form (`atomos_statement::read`, its bounds held before any signature is
/// checked) in the namespace of one of the register's kinds.
///
/// # Errors
///
/// [`Error::Form`] for what is no signed statement of the form -- past its
/// bounds, unsigned, its signatures not written in their one way or a line
/// not the form's -- and what the act's own reading refuses
/// ([`Error::Ledger`], [`Error::Line`]): every field in its one writing,
/// so that the act written again is the very statement it was read from.
/// Whether the
/// signatures hold, and are the right ones, is the register's to judge.
pub fn read(bytes: &[u8]) -> Result<Signed, Error> {
    let signed = atomos_statement::read(bytes).map_err(Error::Form)?;
    Ok(Signed {
        act: act(signed.statement())?,
        signed,
    })
}
