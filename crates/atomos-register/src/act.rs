// SPDX-License-Identifier: Apache-2.0

//! An act of the register (decision 0379 item 1): what it decides, about
//! which subject, by whose signatures -- and its one way of being written,
//! which [`read`] reads strictly and within bounds.
//!
//! An act names its project, its kind, a unique id and its subject, then
//! the fields its kind carries, each on a line of its own and in one order;
//! after them the signatures, each made in the act's own namespace,
//! `atomos-register-<kind>` (decision 0060's signatures), so that no
//! signature over one kind of act, or over anything else atomos signs, is
//! one over another:
//!
//! ```text
//! atomos-register-act
//! project office
//! kind admit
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
//! | Kind | Its fields |
//! | --- | --- |
//! | `admit` | the admission: `identity`, then `name`, `site`, `class` and `owner` where it has them, `role`; where atomos Setup made it, `checkpoint` -- the register's checkpoint it was made against, its size and root (decision 0379 item 16) -- and the device's lines up to its quote ([`crate::device`]); a `key` line for each key bound to it; and last, where Setup made it, its quote's two lines |
//! | `supersede` | `supersedes` and the identity id it replaces, then the admission |
//! | `lock`, `unlock`, `revoke`, `lift`, `wipe`, `suspend`, `release`, `removal` | none: the subject is the whole of it |
//! | `grant` | `person` and the person's opaque id, `key` and the administrator's key, the public halves of the keys their seed makes (decision 0452, R2-2) -- `signing` and the composite signing key's `SubjectPublicKeyInfo` in base64, `recipient` and the HPKE recipient key in base64, `login` and the SSH login key -- `expires` and the day the key expires on (Q-389), and a `right` line for each right granted ([`Rights`]) |
//! | `renewal` | `replaces` and the identity id of the key it replaces, then the grant's lines: the same person's renewed key, which the replaced key's removal goes with in this one act |
//! | `recovery` | `key` and the project's recovery key (Q-384), which the register names from its founding and at every replacement |
//! | `scope` | a `right` line for each right the administrator holds from now |
//! | any other word | `<word> <value>` lines, kept as they are: a kind this reader does not know, which takes effect only under `full` (decision 0379 item 3) |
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
use std::fmt::{self, Write as _};

use atomos_cryptography::base64;
use atomos_cryptography::identity::Public as Seeded;
use atomos_vault::administrator::rights::{Grant, Grants, Right, Scope};
use atomos_vault::administrator::{self, Day, Malformed, PrivateKey, PublicKey, Schemed};

use crate::checkpoint::Head;
use crate::device::{self, Device, Endorsement};
use crate::identity::{Id, Subject};

/// Its first line: the format's name alone, as no number of a form is
/// written before 1.0 (Q-535).
pub const FIRST_LINE: &str = "atomos-register-act";

/// The most bytes of an act a reader takes: its lines and its signatures.
pub const LARGEST: usize = 64 * 1024;

/// The most signatures an act carries: four eyes and room beside them.
pub const SIGNATURES: usize = 8;

/// The most keys an admission binds.
pub const KEYS: usize = 16;

/// The most bytes of a subject's public identity: an RSA-4096 endorsement
/// key's public area is about 600, so this holds every TPM's.
pub const IDENTITY: usize = 4096;

/// The most fields of a kind this reader does not know.
pub const FIELDS: usize = 32;

/// The longest name: of a project, a machine, a site, a class, a kind, a
/// field.
pub const NAME: usize = 63;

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

/// What an admission's `checkpoint` line is, as a refusal names it: the
/// line an admission made in Setup has before its device's part.
const CHECKPOINT: &str = "the register's checkpoint it was made against, `checkpoint <size> <64 \
                          hexadecimal digits>`";

/// The namespace every signature over an act of `kind` is made in.
#[must_use]
pub fn namespace(kind: &Kind) -> String {
    format!("atomos-register-{}", kind.word())
}

/// Whether `name` is a name an act writes: lowercase letters, digits and
/// dashes, at most [`NAME`] bytes, not beginning with a dash.
#[must_use]
pub fn is_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= NAME
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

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
            .or_else(|| is_name(word).then(|| Self::Unknown(word.to_owned())))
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
    /// A kind this reader does not know: its fields as written.
    Fields(Vec<(String, String)>),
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
            | Self::Fields(_) => None,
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
    /// Its lines, as they are signed.
    #[must_use]
    pub fn statement(&self) -> String {
        self.written(Quote::Written)
    }

    /// What the quote of an admission made in atomos Setup is over, its
    /// `qualifyingData`: the digest of its statement written without its
    /// quote's two lines (roadmap M8.14) -- every other line of the act. Of
    /// an act that carries no device's part, which nothing quotes, the
    /// digest of its whole statement.
    #[must_use]
    pub fn quoted(&self) -> [u8; 32] {
        atomos_cryptography::digest::framed(QUOTED, &[self.written(Quote::Left).as_bytes()])
    }

    /// Its lines, its admission's quote written or left out.
    fn written(&self, quote: Quote) -> String {
        let mut text = format!(
            "{FIRST_LINE}\nproject {}\nkind {}\nid {}\nsubject {} {}\n",
            self.project, self.kind, self.id, self.subject, self.about
        );
        match &self.body {
            Body::Bare => {}
            Body::Admission(admission) => admitted(&mut text, admission, quote),
            Body::Supersession {
                supersedes,
                admission,
            } => {
                let _ = writeln!(text, "supersedes {supersedes}");
                admitted(&mut text, admission, quote);
            }
            Body::Grant {
                person,
                key,
                seeded,
                expires,
                rights,
            } => {
                let _ = writeln!(text, "person {person}\nkey {key}");
                seeded_lines(&mut text, seeded);
                let _ = writeln!(text, "expires {expires}");
                granted(&mut text, rights);
            }
            Body::Renewal {
                replaces,
                person,
                key,
                seeded,
                expires,
                rights,
            } => {
                let _ = writeln!(text, "replaces {replaces}\nperson {person}\nkey {key}");
                seeded_lines(&mut text, seeded);
                let _ = writeln!(text, "expires {expires}");
                granted(&mut text, rights);
            }
            Body::Recovery(key) => {
                let _ = writeln!(text, "key {key}");
            }
            Body::Scope(rights) => granted(&mut text, rights),
            Body::Fields(fields) => {
                for (word, value) in fields {
                    let _ = writeln!(text, "{word} {value}");
                }
            }
        }
        text
    }

    /// It, signed with `key`: its first signature.
    ///
    /// # Errors
    ///
    /// What the key could not do.
    pub fn signed(self, key: &PrivateKey) -> Result<Signed, administrator::Error> {
        let mut signed = Signed {
            act: self,
            signatures: Vec::new(),
        };
        signed.cosign(key)?;
        Ok(signed)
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

/// Whether an admission's quote is written: what is signed has it, and
/// what the quote itself covers ([`Act::quoted`]) does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Quote {
    /// Its quote's lines written.
    Written,
    /// Its quote's lines left out.
    Left,
}

/// An admission's lines.
fn admitted(text: &mut String, admission: &Admission, quote: Quote) {
    let _ = writeln!(text, "identity {}", base64::encode(&admission.identity));
    for (word, value) in [
        ("name", &admission.name),
        ("site", &admission.site),
        ("class", &admission.class),
    ] {
        if let Some(value) = value {
            let _ = writeln!(text, "{word} {value}");
        }
    }
    if let Some(owner) = &admission.owner {
        let _ = writeln!(text, "owner {owner}");
    }
    let _ = writeln!(text, "role {}", admission.role.word());
    if let Some(head) = &admission.checkpoint {
        let _ = writeln!(text, "checkpoint {head}");
    }
    if let Some(device) = &admission.device {
        device.unquoted(text);
    }
    for key in &admission.keys {
        let _ = writeln!(text, "key {}", atomos_hexadecimal::encode(key));
    }
    if let (Some(device), Quote::Written) = (&admission.device, quote) {
        device.quoted(text);
    }
}

/// The lines of `seeded` in a grant or a renewal: `signing`, `recipient`
/// and `login`, each in its one writing.
fn seeded_lines(text: &mut String, seeded: &Seeded) {
    let [signing, recipient, login] = seeded.written();
    let _ = writeln!(
        text,
        "signing {signing}\nrecipient {recipient}\nlogin {login}"
    );
}

/// A grant's `right` lines, in the order written: a right this reader does
/// not know by its words.
fn granted(text: &mut String, rights: &Rights) {
    for line in &rights.lines {
        let grant = match line {
            Line::Known(grant) => grant,
            Line::Unknown(unknown) => {
                let _ = writeln!(text, "right {unknown}");
                continue;
            }
        };
        let _ = write!(text, "right {}", grant.right.word());
        let (kind, names) = match &grant.scope {
            Scope::Project => (None, None),
            Scope::Machines(names) => (Some("machines"), Some(names)),
            Scope::Sites(names) => (Some("sites"), Some(names)),
        };
        if let (Some(kind), Some(names)) = (kind, names) {
            let _ = write!(text, " {kind}");
            for name in names {
                let _ = write!(text, " {name}");
            }
        }
        text.push('\n');
    }
}

/// An act and its signatures, as written and read.
#[derive(Debug, Clone)]
pub struct Signed {
    /// What it decides.
    pub act: Act,
    /// The signatures over [`Act::statement`], in the order made.
    pub signatures: Vec<Schemed>,
}

impl Signed {
    /// One signature more over it, with `key`: a second pair of eyes, or
    /// the recovery key.
    ///
    /// # Errors
    ///
    /// What the key could not do.
    pub fn cosign(&mut self, key: &PrivateKey) -> Result<(), administrator::Error> {
        let signature = administrator::Signature::made(
            key,
            &namespace(&self.act.kind),
            self.act.statement().as_bytes(),
        )?;
        self.signatures.push(Schemed::Ed25519(signature));
        Ok(())
    }

    /// It written out: its lines and every signature, as [`read`] reads it.
    #[must_use]
    pub fn text(&self) -> String {
        let mut text = self.act.statement();
        for signature in &self.signatures {
            let _ = write!(text, "{signature}");
        }
        text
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
    /// Longer than an act is.
    #[error("the act is {size} bytes, and an act is at most {LARGEST}")]
    Large {
        /// Its size.
        size: usize,
    },
    /// Not text.
    #[error("the act is not text")]
    Text,
    /// A line that is not the one expected there.
    #[error("line {line} of the act is not {expected}")]
    Line {
        /// Its number, from one.
        line: usize,
        /// What was expected there.
        expected: &'static str,
    },
    /// Its signatures do not read.
    #[error("the act's signatures do not read")]
    Signatures(#[source] Malformed),
    /// Signatures that read, written otherwise than an act writes them.
    #[error(
        "the act's signatures are not written as an act writes them: each armour's lines 70 \
         characters long but its last, none empty"
    )]
    Armour,
    /// No signature, or more than an act carries.
    #[error("the act carries {count} signatures, and an act carries 1 to {SIGNATURES}")]
    Signed {
        /// How many it carries.
        count: usize,
    },
}

/// The lines of an act's text, read one after another.
struct Lines<'a> {
    lines: Vec<&'a str>,
    /// The next line's place, from nought.
    next: usize,
}

impl<'a> Lines<'a> {
    /// What the next line says after `word` and a space, where it begins so;
    /// the line taken only then.
    fn take(&mut self, word: &str) -> Option<&'a str> {
        let value = self
            .lines
            .get(self.next)
            .and_then(|line| line.strip_suffix('\n'))
            .and_then(|line| line.strip_prefix(word))
            .and_then(|rest| rest.strip_prefix(' '))?;
        self.next += 1;
        Some(value)
    }

    /// What the next line says after `word`, read by `read`: an error
    /// naming `expected` where it is not there or does not read.
    fn required<T>(
        &mut self,
        word: &str,
        expected: &'static str,
        read: impl FnOnce(&str) -> Option<T>,
    ) -> Result<T, Error> {
        let line = self.next + 1;
        self.take(word)
            .and_then(read)
            .ok_or(Error::Line { line, expected })
    }

    /// What the next line says after `word`, read by `read`, where it
    /// begins with `word`: an error where it does and does not read.
    fn optional<T>(
        &mut self,
        word: &str,
        expected: &'static str,
        read: impl FnOnce(&str) -> Option<T>,
    ) -> Result<Option<T>, Error> {
        let line = self.next + 1;
        match self.take(word) {
            None => Ok(None),
            Some(value) => read(value).map(Some).ok_or(Error::Line { line, expected }),
        }
    }

    /// The error at the next line.
    fn here(&self, expected: &'static str) -> Error {
        Error::Line {
            line: self.next + 1,
            expected,
        }
    }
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

/// An admission's lines.
fn admission(lines: &mut Lines<'_>) -> Result<Admission, Error> {
    let identity = lines.required(
        "identity",
        "the subject's public identity, `identity <base64>`",
        |written| base64_of(written, IDENTITY),
    )?;
    let name = |written: &str| is_name(written).then(|| written.to_owned());
    let named = lines.optional("name", "its name, `name <name>`", name)?;
    let site = lines.optional("site", "its site, `site <name>`", name)?;
    let class = lines.optional("class", "its class, `class <name>`", name)?;
    let owner = lines.optional(
        "owner",
        "its owner's key, `owner ssh-ed25519 <base64>`",
        key_of,
    )?;
    let role = lines.required(
        "role",
        "what it serves, `role infrastructure` or `role endpoint`",
        Role::read,
    )?;
    let at = lines.next + 1;
    let checkpoint = lines.optional("checkpoint", CHECKPOINT, Head::read)?;
    let device = lines
        .optional(
            "machine-id",
            "the machine's ID, `machine-id <32 hexadecimal digits>`",
            device::machine_id,
        )?
        .map(|machine| unquoted(lines, machine))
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
    while let Some(key) = lines.optional("key", expected, |text| {
        atomos_hexadecimal::decode(text).ok()
    })? {
        if keys.contains(&key) || keys.len() == KEYS {
            return Err(Error::Line {
                line: lines.next,
                expected,
            });
        }
        keys.push(key);
    }
    let device = device.map(|device| quote(lines, device)).transpose()?;
    Ok(Admission {
        identity,
        name: named,
        site,
        class,
        owner,
        role,
        checkpoint,
        device,
        keys,
    })
}

/// A device's lines after its `machine-id`, up to its quote's.
fn unquoted(lines: &mut Lines<'_>, machine: [u8; 16]) -> Result<Device, Error> {
    let certified = lines.required(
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
        while let Some(certificate) = lines.optional("certificate", expected, device::part)? {
            if chain.len() == device::CHAIN {
                return Err(Error::Line {
                    line: lines.next,
                    expected,
                });
            }
            chain.push(certificate);
        }
        if chain.is_empty() {
            return Err(lines.here(expected));
        }
        Endorsement::Certified(chain)
    } else {
        Endorsement::Unverified
    };
    let (handle, storage) = lines.required(
        "srk",
        "its storage root key, `srk <8 hexadecimal digits> <base64>`",
        device::storage,
    )?;
    let attestation = lines.required("lak", "its attestation key, `lak <base64>`", device::part)?;
    let under = lines.required(
        "under",
        "the administrator's key it is signed under, `under <64 hexadecimal digits>`",
        Id::read,
    )?;
    let escrow = lines.required(
        "escrow",
        "its escrow's digest, `escrow <64 hexadecimal digits>`",
        device::digest,
    )?;
    let unlock = lines.required(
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

/// A device's quote's lines, after the keys bound to it.
fn quote(lines: &mut Lines<'_>, device: Device) -> Result<Device, Error> {
    let quote = lines.required("quote", "Setup's quote, `quote <base64>`", device::part)?;
    let signature = lines.required(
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
    let right = words.next().filter(|right| is_name(right))?;
    let scope = match words.next() {
        None => Some(Scope::Project),
        Some(kind) => {
            let mut names = BTreeSet::new();
            let mut listed = Vec::new();
            for name in words {
                if !is_name(name) || names.len() == PLACES {
                    return None;
                }
                names.insert(name.to_owned());
                listed.push(name);
            }
            // Each once, in their order: the one writing.
            if !is_name(kind) || names.is_empty() || !names.iter().map(String::as_str).eq(listed) {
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

/// A grant's `right` lines: one at least, and at most [`RIGHTS`]; each
/// right once; the rights this reader knows in the catalogue's order and
/// held to its rules -- none on nothing, `full` on the whole project and
/// alone, beside no other line, known or not (decision 0096, which every
/// catalogue keeps, so that every reader refuses it alike) -- and the lines
/// it does not know wherever they stand among them, as a later catalogue
/// orders its own.
fn rights(lines: &mut Lines<'_>) -> Result<Rights, Error> {
    let expected = "a right, `right <right>` and `machines` or `sites` and their names, one at \
                    least, each once and in the catalogue's order";
    let first = lines.next;
    let mut written = Vec::new();
    while let Some(line) = lines.optional("right", expected, line_of)? {
        if written.len() == RIGHTS {
            return Err(Error::Line {
                line: lines.next,
                expected,
            });
        }
        written.push(line);
    }
    let refused = || Error::Line {
        line: first + 1,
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

/// A grant's lines and a renewal's after `replaces`: the person, the key,
/// the public halves of the person's seed's keys, the day it expires on,
/// its rights.
fn granting(lines: &mut Lines<'_>) -> Result<Granting, Error> {
    let person = lines.required(
        "person",
        "the person, `person <32 hexadecimal digits>`",
        Person::read,
    )?;
    let key = lines.required(
        "key",
        "the administrator's key, `key ssh-ed25519 <base64>`",
        key_of,
    )?;
    let signing = lines.required(
        "signing",
        "the composite signing key, `signing <base64 SubjectPublicKeyInfo>`",
        |written| atomos_cryptography::signature::PublicKey::read_text(written).ok(),
    )?;
    let recipient = lines.required(
        "recipient",
        "the HPKE recipient key, `recipient <base64>`",
        |written| {
            base64_of(written, atomos_cryptography::hpke::PUBLIC_KEY)
                .and_then(|bytes| atomos_cryptography::hpke::PublicKey::read(&bytes).ok())
        },
    )?;
    let login = lines.required(
        "login",
        "the SSH login key, `login ssh-ed25519 <base64>`",
        key_of,
    )?;
    let seeded = Seeded {
        signing,
        recipient,
        login: *login.raw(),
    };
    let expires = lines.required(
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
        rights: rights(lines)?,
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

/// The fields of a kind this reader does not know: up to the signatures.
fn fields(lines: &mut Lines<'_>) -> Result<Vec<(String, String)>, Error> {
    let expected = "a field, `<name> <value>` of printable characters";
    let mut fields = Vec::new();
    while let Some(line) = lines.lines.get(lines.next) {
        let Some(line) = line.strip_suffix('\n') else {
            break;
        };
        if line.starts_with("signature ") {
            break;
        }
        let (word, value) = line
            .split_once(' ')
            .filter(|(word, value)| {
                is_name(word)
                    && !value.is_empty()
                    && value.len() <= VALUE
                    && value
                        .bytes()
                        .all(|byte| byte.is_ascii_graphic() || byte == b' ')
                    && value.trim() == *value
            })
            .ok_or_else(|| lines.here(expected))?;
        if fields.len() == FIELDS {
            return Err(lines.here(expected));
        }
        fields.push((word.to_owned(), value.to_owned()));
        lines.next += 1;
    }
    Ok(fields)
}

/// The fields an act of `kind` carries, read from `lines`.
fn body(kind: &Kind, lines: &mut Lines<'_>) -> Result<Body, Error> {
    Ok(match kind {
        Kind::Admit => Body::Admission(admission(lines)?),
        Kind::Supersede => Body::Supersession {
            supersedes: lines.required(
                "supersedes",
                "the identity it replaces, `supersedes <64 hexadecimal digits>`",
                Id::read,
            )?,
            admission: admission(lines)?,
        },
        Kind::Grant => {
            let Granting {
                person,
                key,
                seeded,
                expires,
                rights,
            } = granting(lines)?;
            Body::Grant {
                person,
                key,
                seeded,
                expires,
                rights,
            }
        }
        Kind::Renewal => {
            let replaces = lines.required(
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
            } = granting(lines)?;
            Body::Renewal {
                replaces,
                person,
                key,
                seeded,
                expires,
                rights,
            }
        }
        Kind::Recovery => Body::Recovery(lines.required(
            "key",
            "the recovery key, `key ssh-ed25519 <base64>`",
            key_of,
        )?),
        Kind::Scope => Body::Scope(rights(lines)?),
        Kind::Unknown(_) => Body::Fields(fields(lines)?),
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

/// The act `bytes` hold, and its signatures.
///
/// # Errors
///
/// [`Error`] for anything that is not every line in its one way of being
/// written -- its first line, the project, the kind, the id, the subject and
/// the fields its kind carries, each within its bound -- followed by one to
/// [`SIGNATURES`] signatures, each of a scheme atomos knows, the whole at
/// most [`LARGEST`] bytes. Whether the signatures hold, and are the right
/// ones, is the register's to judge.
pub fn read(bytes: &[u8]) -> Result<Signed, Error> {
    if bytes.len() > LARGEST {
        return Err(Error::Large { size: bytes.len() });
    }
    let text = std::str::from_utf8(bytes).map_err(|_| Error::Text)?;
    let mut lines = Lines {
        lines: text.split_inclusive('\n').collect(),
        next: 0,
    };
    if lines.lines.first() != Some(&format!("{FIRST_LINE}\n").as_str()) {
        return Err(Error::Line {
            line: 1,
            expected: "the format's name, `atomos-register-act`",
        });
    }
    lines.next = 1;
    let project = lines.required("project", "the project's name, `project <name>`", |name| {
        is_name(name).then(|| name.to_owned())
    })?;
    let kind = lines.required("kind", "what it decides, `kind <name>`", Kind::read)?;
    let id = lines.required("id", "its id, `id <64 hexadecimal digits>`", ActId::read)?;
    let (subject, about) = lines.required(
        "subject",
        "its subject, `subject <kind> <64 hexadecimal digits>`",
        |written| {
            let (kind, id) = written.split_once(' ')?;
            Some((Subject::read(kind)?, Id::read(id)?))
        },
    )?;
    let body = body(&kind, &mut lines)?;
    let signed: usize = lines.lines[..lines.next]
        .iter()
        .map(|line| line.len())
        .sum();
    let signatures = Schemed::read(&text[signed..], lines.next + 1).map_err(Error::Signatures)?;
    if signatures.is_empty() || signatures.len() > SIGNATURES {
        return Err(Error::Signed {
            count: signatures.len(),
        });
    }
    // The armour's reader takes its lines wrapped anyhow, as OpenSSH
    // writes and reads them; an act has one writing, its own.
    let written: String = signatures.iter().map(ToString::to_string).collect();
    if written != text[signed..] {
        return Err(Error::Armour);
    }
    Ok(Signed {
        act: Act {
            project,
            kind,
            id,
            subject,
            about,
            body,
        },
        signatures,
    })
}
