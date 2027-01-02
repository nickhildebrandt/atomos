// SPDX-License-Identifier: Apache-2.0

//! The register of every kind of key atomos makes or keeps (Q-489: "a
//! register of every key kind"; roadmap M4.62): one [`KeyKind`] each, and
//! as data beside it its class, its holder, its home, what it is kept in
//! today, its purpose in the standard, how it comes to be, its lifetime,
//! how it is rotated, revoked and recovered when lost.
//!
//! A kind names its [`Purpose`], never an algorithm of its own: the
//! algorithm is the purpose's row's, the profile the code reads where the
//! row is held and what the code does today where it is planned
//! ([`KeyKind::algorithm`]), so that the standard and the register cannot
//! say two things.
//!
//! The register is a type, not a list checked against the code: each
//! generator of a new key takes a kind -- [`crate::key::PrivateKey::made`]
//! for a signing or authenticating key, [`crate::key::x25519_made`] for an
//! X25519 key, [`crate::random::key`] for a symmetric one -- and refuses
//! one whose purpose's algorithm is another; no crate but this one reaches
//! OpenSSL (decision 0261), so outside it a new key is made by its kind.
//!
//! What still makes key material without a kind, named so that it is not
//! taken for covered: a key derived from a seed or a phrase everybody has
//! -- the test world's authority and zone
//! ([`crate::key::PrivateKey::ed25519_from_seed`]), the test device's
//! `WireGuard` key ([`crate::key::x25519_clamped`]); a key the TPM makes
//! under a template, the journal's anchor; a secret drawn by
//! [`crate::random::private`], which is for secrets no row names -- NTS's
//! cookie keys and the Secret portal's secrets among them, whose purposes
//! the standard has no row for yet, and an administrator's seed, which
//! `atomos-vault` draws and derives the administrator's keys from (roadmap
//! M4.19), until roadmap M4.20 gives it and its keys their kinds.
//! [`KeyKind::Probe`], a test's key of an algorithm it names, is made only
//! where the feature `probe` is on, which a dev-dependency alone turns on
//! (C-CRYPTO-3).
//!
//! Q-489 puts private keys in three homes alone -- people, the project's
//! vault, a machine's TPM. A key made at every start and kept nowhere at
//! rest has no home to be kept in ([`Home::Memory`]). A kind outside the
//! three is so by a recorded decision alone ([`Home::Excepted`]), or is
//! an open question of the owner's ([`Home::Undecided`]): the register
//! says either, and decides neither.
//!
//! Keys a protocol makes and forgets inside one exchange -- the age
//! wrapping's ephemeral X25519 key, the Secret Service's Diffie-Hellman
//! of its transfer, TLS's key shares -- are the protocol's, not kinds of
//! the register.

use super::{Profile, Purpose, Status};
use crate::key::Kind;

/// The register's one list: each kind with its word and its row, so that
/// no kind is without either, no row stands for none, and
/// [`KeyKind::ALL`] holds each once, by construction.
macro_rules! register {
    ($($(#[$doc:meta])* $kind:ident = $word:literal => $row:expr,)*) => {
        /// A kind of key atomos makes or keeps: one row of the register each.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum KeyKind {
            $($(#[$doc])* $kind,)*
            /// A key a test makes of an algorithm it names, to run a
            /// function over every algorithm it takes: kept nowhere, and
            /// trusted by nothing a machine runs. Made only by
            /// `KeyKind::probe`, which the feature `probe` alone
            /// compiles -- a test's dev-dependency's, C-CRYPTO-3 -- so that
            /// no program makes a key of no row.
            Probe(Probed),
        }

        impl KeyKind {
            /// Every kind but [`KeyKind::Probe`], in the register's order.
            pub const ALL: [Self; [$(stringify!($kind)),*].len()] = [$(Self::$kind),*];

            /// Its word, as the register's table and the tests name it.
            #[must_use]
            pub fn word(self) -> &'static str {
                match self {
                    $(Self::$kind => $word,)*
                    Self::Probe(_) => "probe",
                }
            }

            /// Its row.
            #[must_use]
            pub fn row(self) -> &'static KeyRow {
                match self {
                    $(Self::$kind => {
                        const ROW: KeyRow = $row;
                        &ROW
                    })*
                    Self::Probe(_) => &PROBE,
                }
            }
        }
    };
}

/// What a key does (NIST SP 800-57 Part 1 Rev. 5, section 5.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Class {
    /// A private signature key: signs data.
    Signature,
    /// A certification authority's private key: signs certificates.
    Certification,
    /// A private authentication key: proves its holder in a protocol.
    Authentication,
    /// A private static key-agreement key.
    KeyAgreement,
    /// A symmetric key that wraps other keys.
    KeyWrapping,
    /// A symmetric key that encrypts data.
    DataEncryption,
    /// A shared secret its holders present to each other.
    SharedSecret,
    /// A symmetric authentication key: a MAC's, which proves data its
    /// holder's own (SP 800-57 Part 1, section 5.1.1).
    SymmetricAuthentication,
}

/// Whose key it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Holder {
    /// The project.
    Project,
    /// One machine of the project.
    Machine,
    /// A router pair of the project.
    RouterPair,
    /// A site's cluster.
    Cluster,
    /// A person: an administrator, or one who logs in.
    Person,
    /// A device of a person's that is no machine of the project.
    Device,
    /// A test.
    Test,
}

/// Where a kind of key lives (Q-489).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Home {
    /// A person: their own key file under their passphrase, a file of
    /// theirs in their home, or paper they keep.
    Person,
    /// The project's vault: an entry of it, or a compartment.
    Vault,
    /// A machine's TPM: made in it, or sealed to it.
    Tpm,
    /// Nowhere at rest: made or derived at every start, or for one run,
    /// and held in memory alone.
    Memory,
    /// Outside the three, by a recorded decision, until it ends.
    Excepted {
        /// The decision.
        decision: &'static str,
        /// What ends it.
        until: &'static str,
    },
    /// Outside the three, and not decided: the owner's question.
    Undecided {
        /// The question, and where it stands.
        question: &'static str,
    },
}

impl Home {
    /// Whether it is one of Q-489's three, or memory alone.
    #[must_use]
    pub fn is_one_of_the_three_or_none(self) -> bool {
        matches!(self, Self::Person | Self::Vault | Self::Tpm | Self::Memory)
    }

    /// Whether a key kept in `place` is at this home.
    #[must_use]
    pub fn holds(self, place: Place) -> bool {
        match self {
            Self::Person => matches!(
                place,
                Place::AdministratorFile | Place::Paper | Place::PersonHome | Place::Collection
            ),
            Self::Vault => matches!(
                place,
                Place::ProjectVault | Place::Compartment | Place::SigningCompartment
            ),
            Self::Tpm => matches!(place, Place::TpmSealed | Place::TpmWrapped),
            Self::Memory => place == Place::Memory,
            Self::Excepted { .. } | Self::Undecided { .. } => false,
        }
    }
}

impl std::fmt::Display for Home {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Person => formatter.write_str("a person"),
            Self::Vault => formatter.write_str("the project's vault"),
            Self::Tpm => formatter.write_str("the machine's TPM"),
            Self::Memory => formatter.write_str("none at rest"),
            Self::Excepted { decision, until } => {
                write!(formatter, "excepted by {decision}, until {until}")
            }
            Self::Undecided { question } => write!(formatter, "not decided: {question}"),
        }
    }
}

/// Where a key is kept today.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Place {
    /// An entry of the project's vault.
    ProjectVault,
    /// The machine's compartment of the project's vault,
    /// `machines/<machine>`.
    Compartment,
    /// The compartment of the project's vault a key the project signs with
    /// is kept in alone, `signing/<key>`, which no machine's vault is made
    /// of (Q-485).
    SigningCompartment,
    /// The machine's vault, which its image carries.
    MachineVault,
    /// The machine's runtime vault, on its pool.
    RuntimeVault,
    /// A property of the machine's pool, sealed under its vault's
    /// passphrase.
    PoolProperty,
    /// The keys directory beside the project, `atomos.project.keys`.
    KeysDirectory,
    /// The administrator's key file, under their passphrase.
    AdministratorFile,
    /// Paper, printed once.
    Paper,
    /// A file in the person's home, theirs alone.
    PersonHome,
    /// The person's collection, wrapped to each of their devices and their
    /// recovery key (decision 0316 point 4).
    Collection,
    /// Sealed to the machine's TPM, on its EFI System Partition.
    TpmSealed,
    /// Wrapped to the project's recovery key, on every EFI System
    /// Partition of the device's boot set (`EFI/atomos/vault/escrow`).
    Escrow,
    /// Wrapped under a device's own unlock key, on every EFI System
    /// Partition of its boot set (`EFI/atomos/vault/master`).
    MasterWrap,
    /// Wrapped by the machine's TPM: a blob only it loads, kept beside
    /// what it serves.
    TpmWrapped,
    /// Memory alone.
    Memory,
}

impl std::fmt::Display for Place {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::ProjectVault => "the project's vault",
            Self::Compartment => "the machine's compartment of the project's vault",
            Self::SigningCompartment => "its own compartment of the project's vault, `signing/`",
            Self::MachineVault => "the machine's vault",
            Self::RuntimeVault => "the machine's runtime vault",
            Self::PoolProperty => "a property of the machine's pool",
            Self::KeysDirectory => "the keys directory",
            Self::AdministratorFile => "the administrator's key file",
            Self::Paper => "paper",
            Self::PersonHome => "the person's home",
            Self::Collection => {
                "the person's collection, wrapped to each of their devices and their recovery key"
            }
            Self::TpmSealed => "sealed to the TPM",
            Self::Escrow => "the escrow on the device's EFI System Partitions",
            Self::MasterWrap => "the master wrap on the device's EFI System Partitions",
            Self::TpmWrapped => "wrapped by the TPM",
            Self::Memory => "memory",
        })
    }
}

impl Place {
    /// The decision that keeps a copy of a key here besides its home, where
    /// one does: a device's unlock key escrowed to the recovery key, and
    /// the machine vault's key wrapped under the device's own, on every
    /// EFI System Partition (decision 0258 as amended, D-20261224-0120);
    /// and the machine's vault its image carries, rebuilt from the
    /// project's vault at every build (roadmap M4.58).
    #[must_use]
    pub fn copied_by(self) -> Option<&'static str> {
        match self {
            Self::Escrow | Self::MasterWrap => Some("decision 0258"),
            Self::MachineVault => Some("roadmap M4.58"),
            Self::ProjectVault
            | Self::Compartment
            | Self::SigningCompartment
            | Self::RuntimeVault
            | Self::PoolProperty
            | Self::KeysDirectory
            | Self::AdministratorFile
            | Self::Paper
            | Self::PersonHome
            | Self::Collection
            | Self::TpmSealed
            | Self::TpmWrapped
            | Self::Memory => None,
        }
    }
}

/// How a key comes to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Origin {
    /// Made from the private generator, by this crate's generator of its
    /// algorithm.
    Made,
    /// Derived from a key of another kind, under a label of its own.
    Derived(KeyKind),
    /// Made by a program atomos starts, or a device, that holds it.
    Program(&'static str),
    /// Derived from the words of a recovery code, by `atomos-recovery`'s
    /// engine under the label of the code's kind: the code is the key, kept
    /// on paper (decision 0060, amended 2026-12-24).
    Code,
}

/// The algorithm a kind's keys are, as the standard's row for its purpose
/// says it today.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    /// A private key of a [`Kind`]: [`crate::key::PrivateKey::made`]'s.
    Key(Kind),
    /// An X25519 private key: [`crate::key::x25519_made`]'s.
    X25519,
    /// A symmetric key of so many bytes: [`crate::random::key`]'s.
    Symmetric(usize),
    /// Chosen by what makes it -- the TPM, or software atomos configures --
    /// as the standard's row says it, in its words.
    Delegated(&'static str),
}

impl std::fmt::Display for Algorithm {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Key(kind) => formatter.write_str(&Profile::Key(*kind).primary()),
            Self::X25519 => formatter.write_str("X25519"),
            Self::Symmetric(bytes) => write!(formatter, "{} random bits", bytes * 8),
            Self::Delegated(primary) => formatter.write_str(primary),
        }
    }
}

/// How long a key lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lifetime {
    /// Until a person rotates it.
    Rotated,
    /// So many days at the most.
    Days(i64),
    /// So many years, unless the configuration says otherwise.
    Years(i64),
    /// One start of the machine.
    Start,
    /// Its holder's life.
    Life,
    /// One run of what makes it: a test, a start, a build.
    Run,
    /// One connection.
    Connection,
}

impl std::fmt::Display for Lifetime {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rotated => formatter.write_str("until rotated"),
            Self::Days(days) => write!(formatter, "{days} days at the most"),
            Self::Years(years) => write!(formatter, "{years} year{}", plural(*years)),
            Self::Start => formatter.write_str("one start"),
            Self::Life => formatter.write_str("its holder's life"),
            Self::Run => formatter.write_str("one run of what makes it"),
            Self::Connection => formatter.write_str("one connection"),
        }
    }
}

/// How a key is made anew.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rotation {
    /// By a command of atomos's: its words after `atomos`, and what it is
    /// given.
    Command {
        /// The command's words, as `atomos <words>` runs it.
        words: &'static str,
        /// What it is given, as a person reads it.
        given: &'static str,
    },
    /// By itself: made or derived anew as it says.
    Itself(&'static str),
    /// Never while what it keeps lives: why.
    Never(&'static str),
    /// Not yet: why, and the roadmap row that brings it.
    Planned(&'static str),
}

impl std::fmt::Display for Rotation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Command { words, given } => write!(formatter, "`atomos {words}` {given}"),
            Self::Itself(how) | Self::Never(how) | Self::Planned(how) => formatter.write_str(how),
        }
    }
}

/// The ending of `count` things: none for one.
fn plural(count: i64) -> &'static str {
    if count == 1 { "" } else { "s" }
}

impl std::fmt::Display for Class {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Signature => "signature",
            Self::Certification => "certification",
            Self::Authentication => "authentication",
            Self::KeyAgreement => "key agreement",
            Self::KeyWrapping => "key wrapping",
            Self::DataEncryption => "data encryption",
            Self::SharedSecret => "shared secret",
            Self::SymmetricAuthentication => "symmetric authentication",
        })
    }
}

impl std::fmt::Display for Holder {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Project => "the project",
            Self::Machine => "a machine",
            Self::RouterPair => "a router pair",
            Self::Cluster => "a site's cluster",
            Self::Person => "a person",
            Self::Device => "a person's device",
            Self::Test => "a test",
        })
    }
}

impl std::fmt::Display for Origin {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Made => formatter.write_str("made by atomos"),
            Self::Derived(from) => write!(formatter, "derived from {from}"),
            Self::Program(by) => write!(formatter, "made by {by}"),
            Self::Code => formatter.write_str("derived from its recovery code's words"),
        }
    }
}

/// One row of the register.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyRow {
    /// What it is, as a person reads it.
    pub what: &'static str,
    /// What it does.
    pub class: Class,
    /// Whose it is.
    pub holder: Holder,
    /// Where it lives (Q-489).
    pub home: Home,
    /// Where it is kept today.
    pub kept: &'static [Place],
    /// Where a copy of it is kept besides its home, by a decision of its
    /// own ([`Place::copied_by`]).
    pub copies: &'static [Place],
    /// What brings it home where it is kept elsewhere today: the decision
    /// and the block or roadmap row that carry it.
    pub moving: Option<&'static str>,
    /// Its row of the standard.
    pub purpose: Purpose,
    /// How it comes to be.
    pub origin: Origin,
    /// How long it lives.
    pub lifetime: Lifetime,
    /// How it is made anew.
    pub rotation: Rotation,
    /// How it is revoked: what stops it being trusted.
    pub revocation: &'static str,
    /// What is done where it is lost.
    pub loss: &'static str,
}

/// The algorithm of a [`KeyKind::Probe`]: a test's alone to choose, by
/// `KeyKind::probe`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Probed(Kind);

impl Probed {
    /// The algorithm the test chose.
    #[must_use]
    pub fn kind(self) -> Kind {
        self.0
    }
}

impl KeyKind {
    /// A test's key of `kind`, an algorithm it names: compiled for this
    /// crate's own tests and where the feature `probe` is on, which only a
    /// dev-dependency turns on (C-CRYPTO-3).
    #[cfg(any(test, feature = "probe"))]
    #[must_use]
    pub fn probe(kind: Kind) -> Self {
        Self::Probe(Probed(kind))
    }

    /// Whether atomos's generators make its keys: a kind derived from
    /// another, or made by a program or a device that holds it, is never
    /// made by them.
    #[must_use]
    pub fn is_made(self) -> bool {
        self.row().origin == Origin::Made
    }
}

impl KeyKind {
    /// The algorithm its keys are: its purpose's ([`Purpose::algorithm`]),
    /// and a probe's own.
    #[must_use]
    pub fn algorithm(self) -> Option<Algorithm> {
        match self {
            Self::Probe(probed) => Some(Algorithm::Key(probed.0)),
            kind => kind.row().purpose.algorithm(),
        }
    }
}

impl Purpose {
    /// The algorithm of the keys made for it, as the profile the code reads
    /// says it -- the row's where the row is held, what the code does today
    /// where it is planned -- or the TPM's or a program's where it is
    /// delegated. `None` for a purpose of no key a generator makes: one
    /// nothing of atomos does yet, or whose profile is no key's.
    #[must_use]
    pub fn algorithm(self) -> Option<Algorithm> {
        match self.row().status {
            Status::Held(profile)
            | Status::Planned {
                today: Some(profile),
                ..
            } => profile.algorithm(),
            Status::Delegated { .. } => Some(Algorithm::Delegated(self.row().primary)),
            Status::Planned { today: None, .. } | Status::Unbuilt => None,
        }
    }
}

impl Profile {
    /// The algorithm of a key this profile makes, where it makes one.
    #[must_use]
    pub fn algorithm(self) -> Option<Algorithm> {
        match self {
            Self::Key(kind) => Some(Algorithm::Key(kind)),
            Self::Certificates(certificates) => Some(Algorithm::Key(certificates.key)),
            Self::X25519 => Some(Algorithm::X25519),
            Self::Seal(seal) => Some(Algorithm::Symmetric(seal.aead.key())),
            // A key of its own per object, wrapped under the caller's.
            Self::ObjectSeal(object) => Some(Algorithm::Symmetric(object.aead.key())),
            // A collection's key, whose one-time keys are derived from it.
            Self::OneSeal(one_seal) => Some(Algorithm::Symmetric(one_seal.aead.key())),
            Self::RawKey(bytes) => Some(Algorithm::Symmetric(bytes)),
            // HMAC's key: 256 bits, the Mac row's least.
            Self::Mac(_) => Some(Algorithm::Symmetric(atomos_secret::KEY)),
            // SSH's signatures: Ed25519 for every key, the persons', the
            // authorities' and the host's, as the row's today has it.
            Self::SshSignatures(_) => Some(Algorithm::Key(Kind::Ed25519)),
            // A one-time password's seed: as long as the digest a new seed's
            // HMAC runs over, the profile's first.
            Self::OneTime(one_time) => one_time
                .digests
                .first()
                .map(|digest| Algorithm::Symmetric(digest.length())),
            Self::Password(_)
            | Self::KeyDerivation(_)
            | Self::Digest(_)
            | Self::Randomness
            | Self::TlsClients
            | Self::TlsServers
            | Self::TlsVersions
            | Self::Chap
            | Self::Link(_)
            | Self::QuicPackets(_)
            | Self::Checksum
            | Self::SshKeyAgreement(_)
            | Self::SshCiphersAndMacs(_)
            | Self::ForeignSignatures(_)
            | Self::SignedTokens(_)
            | Self::Passphrases(_) => None,
        }
    }
}

impl std::fmt::Display for KeyKind {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.row().what)
    }
}

/// What a person does where an administrator's own key is lost.
const ADMINISTRATOR_LOST: &str = "another administrator removes it with `atomos admin remove` and \
                                  admits a new one; where none is left, the recovery key admits \
                                  one";

/// What a build does where a key of the project's vault it needs is lost.
const VAULT_ENTRY_LOST: &str = "kept by the project's vault, whose loss is the recovery key's to \
                                mend";

/// What a key made at every start needs where it is lost: nothing.
const MADE_AT_START: &str = "made again at the next start";

/// The test's own: nothing outlives its run.
const PROBE: KeyRow = KeyRow {
    what: "a key a test makes of an algorithm no kind is made with",
    class: Class::Signature,
    holder: Holder::Test,
    home: Home::Memory,
    kept: &[Place::Memory],
    copies: &[],
    moving: None,
    purpose: Purpose::Signature,
    origin: Origin::Made,
    lifetime: Lifetime::Run,
    rotation: Rotation::Itself("made for each run"),
    revocation: "trusted by nothing a machine runs",
    loss: "nothing: it ends with its run",
};

// The register: each kind, its word and its row, in its order.
register! {
    /// An administrator's own key (decision 0057): signs their acts and
    /// opens the project's vault.
    Administrator = "administrator" => KeyRow {
        what: "an administrator's own key",
        class: Class::Signature,
        holder: Holder::Person,
        home: Home::Person,
        kept: &[Place::AdministratorFile],
        copies: &[],
        moving: None,
        purpose: Purpose::Signature,
        origin: Origin::Made,
        lifetime: Lifetime::Years(ADMINISTRATOR_YEARS),
        rotation: Rotation::Command {
            words: "key rotate administrator",
            given: "by its holder, signed by the old key",
        },
        revocation: "`atomos admin remove`, which seals the vault under a new key",
        loss: ADMINISTRATOR_LOST,
    },
    /// The project's recovery key: opens the vault and admits an
    /// administrator where none is left.
    Recovery = "recovery" => KeyRow {
        what: "the project's recovery key",
        class: Class::Signature,
        holder: Holder::Project,
        home: Home::Person,
        kept: &[Place::Paper],
        copies: &[],
        moving: None,
        purpose: Purpose::Signature,
        origin: Origin::Code,
        lifetime: Lifetime::Rotated,
        rotation: Rotation::Command {
            words: "admin remove",
            given: "with `--rotate-recovery`, as one who held its paper leaves",
        },
        revocation: "rotated: the vault, and the escrow of each device installed after, are \
                     no longer sealed to it",
        loss: "made anew by an administrator, the vault sealed to the new one; a device \
               whose escrow names the old one is installed again (roadmap M8.48)",
    },
    /// The key of an administrator's credential for one connection to a
    /// machine's receiver (decision 0098).
    Admission = "admission" => KeyRow {
        what: "the key of an administrator's credential for one connection",
        class: Class::Authentication,
        holder: Holder::Person,
        home: Home::Memory,
        kept: &[Place::Memory],
        copies: &[],
        moving: None,
        purpose: Purpose::InternalCertificates,
        origin: Origin::Made,
        lifetime: Lifetime::Connection,
        rotation: Rotation::Itself("made for each connection"),
        revocation: "its certificate's minutes run out",
        loss: "nothing: it ends with its connection",
    },
    /// The key `atomos` hands a person's SSH agent once, to ask whether it
    /// takes the constraints an administrator's login key is added with,
    /// and takes away again at once.
    AgentQuestion = "agent-question" => KeyRow {
        what: "the key an SSH agent is asked with whether it takes a key's constraints",
        class: Class::Signature,
        holder: Holder::Person,
        home: Home::Memory,
        kept: &[Place::Memory],
        copies: &[],
        moving: None,
        purpose: Purpose::Signature,
        origin: Origin::Made,
        lifetime: Lifetime::Run,
        rotation: Rotation::Itself("made for each question an agent is asked"),
        revocation: "taken away from the agent as soon as it answered",
        loss: "nothing: it ends with its question",
    },
    /// The project vault's key, which seals every entry and is wrapped to
    /// each administrator and the recovery key.
    ProjectVault = "project-vault" => KeyRow {
        what: "the project vault's key",
        class: Class::KeyWrapping,
        holder: Holder::Project,
        home: Home::Vault,
        kept: &[Place::ProjectVault],
        copies: &[],
        moving: None,
        purpose: Purpose::LongLivedAead,
        origin: Origin::Made,
        lifetime: Lifetime::Rotated,
        rotation: Rotation::Command {
            words: "admin remove",
            given: "as an administrator leaves",
        },
        revocation: "made anew as an administrator is removed",
        loss: "wrapped to every administrator and the recovery key: lost only with all of them",
    },
    /// The key of the project vault's tag, its last line over every line
    /// above it: derived from the vault's key under `atomos vault tag`
    /// wherever the vault is opened or written, and kept nowhere.
    ProjectVaultTag = "project-vault-tag" => KeyRow {
        what: "the key of the project vault's tag",
        class: Class::SymmetricAuthentication,
        holder: Holder::Project,
        home: Home::Memory,
        kept: &[Place::Memory],
        copies: &[],
        moving: None,
        purpose: Purpose::Mac,
        origin: Origin::Derived(KeyKind::ProjectVault),
        lifetime: Lifetime::Run,
        rotation: Rotation::Itself("derived again wherever the vault is opened or written"),
        revocation: "with the project vault's key",
        loss: "derived again from the project vault's key",
    },
    /// A machine vault's key, which seals what the machine's image
    /// carries.
    MachineVault = "machine-vault" => KeyRow {
        what: "a machine vault's key",
        class: Class::KeyWrapping,
        holder: Holder::Machine,
        home: Home::Vault,
        kept: &[Place::Compartment],
        copies: &[Place::MachineVault, Place::MasterWrap],
        moving: None,
        purpose: Purpose::LongLivedAead,
        origin: Origin::Made,
        lifetime: Lifetime::Life,
        rotation: Rotation::Command {
            words: "vault delete",
            given: "`machines/<machine>`, the machine's compartment, for a machine installed anew",
        },
        revocation: "the machine installed anew from a vault made anew",
        loss: VAULT_ENTRY_LOST,
    },
    /// The key of a machine vault's tag, its last line over every line
    /// above it: derived from the vault's key under `atomos vault tag`
    /// wherever the vault is opened or written, and kept nowhere.
    MachineVaultTag = "machine-vault-tag" => KeyRow {
        what: "the key of a machine vault's tag",
        class: Class::SymmetricAuthentication,
        holder: Holder::Machine,
        home: Home::Memory,
        kept: &[Place::Memory],
        copies: &[],
        moving: None,
        purpose: Purpose::Mac,
        origin: Origin::Derived(KeyKind::MachineVault),
        lifetime: Lifetime::Run,
        rotation: Rotation::Itself("derived again wherever the vault is opened or written"),
        revocation: "with the machine vault's key",
        loss: "derived again from the machine vault's key",
    },
    /// The passphrase a machine's image's vault is opened with: typed by a
    /// person, or handed over by the hypervisor, and handed to the
    /// installation, which opens the image's vault with it once and keeps
    /// nothing of it on the device (decision 0258 as amended).
    MachinePassphrase = "machine-passphrase" => KeyRow {
        what: "the passphrase a machine's image's vault opens with",
        class: Class::KeyWrapping,
        holder: Holder::Machine,
        home: Home::Vault,
        kept: &[Place::Compartment],
        copies: &[],
        moving: None,
        purpose: Purpose::Passphrases,
        origin: Origin::Made,
        lifetime: Lifetime::Life,
        rotation: Rotation::Command {
            words: "vault delete",
            given: "`machines/<machine>`, the machine's compartment, for a machine installed anew",
        },
        revocation: "the machine installed anew from a vault made anew",
        loss: VAULT_ENTRY_LOST,
    },
    /// A device's own unlock key (D-20261224-0120, decision 0258 as
    /// amended): made once by the installation from the kernel's and the
    /// TPM's generators combined, sealed to the TPM and escrowed to the
    /// project's recovery key. The key the machine vault's key is wrapped
    /// under on the device, the early datasets' key, the device vault's
    /// and each pool's are derived from it, so that two devices of one
    /// image share none of them.
    DeviceUnlock = "device-unlock" => KeyRow {
        what: "a device's own unlock key",
        class: Class::KeyWrapping,
        holder: Holder::Machine,
        home: Home::Tpm,
        kept: &[Place::TpmSealed],
        copies: &[Place::Escrow],
        moving: None,
        purpose: Purpose::LongLivedAead,
        origin: Origin::Program("atomos Setup: the kernel's and the TPM's generators, combined"),
        lifetime: Lifetime::Life,
        rotation: Rotation::Never("sealed again with the same key"),
        revocation: "the device installed anew",
        loss: "the escrow on the device's EFI System Partitions, opened by the recovery key",
    },
    /// The key a machine's runtime vault seals what the machine makes for
    /// itself under.
    RuntimeVault = "runtime-vault" => KeyRow {
        what: "a machine's runtime vault's key",
        class: Class::KeyWrapping,
        holder: Holder::Machine,
        home: Home::Undecided {
            question: "a store on the machine's pool sealed under a key derived from its \
                       vault, which Q-489's three homes do not name",
        },
        kept: &[Place::RuntimeVault],
        copies: &[],
        moving: None,
        purpose: Purpose::LongLivedAead,
        origin: Origin::Made,
        lifetime: Lifetime::Life,
        rotation: Rotation::Never("it lives as long as the machine's pool"),
        revocation: "the pool made anew",
        loss: "what the machine made for itself is lost, and nothing is made in its place: \
               installing the machine again makes a new one (D-20261225-0413-3)",
    },
    /// The key of a machine's runtime vault's tag, its last line over every
    /// line above it: derived from the runtime vault's key under `atomos
    /// vault tag` wherever the vault is opened or written, and kept
    /// nowhere.
    RuntimeVaultTag = "runtime-vault-tag" => KeyRow {
        what: "the key of a machine's runtime vault's tag",
        class: Class::SymmetricAuthentication,
        holder: Holder::Machine,
        home: Home::Memory,
        kept: &[Place::Memory],
        copies: &[],
        moving: None,
        purpose: Purpose::Mac,
        origin: Origin::Derived(KeyKind::RuntimeVault),
        lifetime: Lifetime::Run,
        rotation: Rotation::Itself("derived again wherever the vault is opened or written"),
        revocation: "with the runtime vault's key",
        loss: "derived again from the runtime vault's key",
    },
    /// The key a machine's runtime vault is opened with, derived from the
    /// device's unlock key at every start (`atomos device vault`).
    RuntimeVaultOpening = "runtime-vault-opening" => KeyRow {
        what: "the key a machine's runtime vault opens with",
        class: Class::KeyWrapping,
        holder: Holder::Machine,
        home: Home::Memory,
        kept: &[Place::Memory],
        copies: &[],
        moving: None,
        purpose: Purpose::LongLivedAead,
        origin: Origin::Derived(KeyKind::DeviceUnlock),
        lifetime: Lifetime::Start,
        rotation: Rotation::Itself("derived again at every start"),
        revocation: "with the device's unlock key",
        loss: MADE_AT_START,
    },
    /// The key of a pool's encryption, derived from the device's unlock
    /// key at every start (`atomos pool <pool>`).
    Pool = "pool" => KeyRow {
        what: "a pool's encryption key",
        class: Class::DataEncryption,
        holder: Holder::Machine,
        home: Home::Memory,
        kept: &[Place::Memory],
        copies: &[],
        moving: None,
        purpose: Purpose::DiskEncryption,
        origin: Origin::Derived(KeyKind::DeviceUnlock),
        lifetime: Lifetime::Start,
        rotation: Rotation::Itself("derived again at every start"),
        revocation: "with the device's unlock key",
        loss: "derived again from the device's unlock key, which its escrow keeps",
    },
    /// The key of the early datasets, which hold the runtime vault and the
    /// journal before the pool's own key is had: derived from the device's
    /// unlock key at every start (`atomos early key`, Q-399 as amended),
    /// kept nowhere.
    EarlyDatasets = "early-datasets" => KeyRow {
        what: "the early datasets' key",
        class: Class::DataEncryption,
        holder: Holder::Machine,
        home: Home::Memory,
        kept: &[Place::Memory],
        copies: &[],
        moving: None,
        purpose: Purpose::DiskEncryption,
        origin: Origin::Derived(KeyKind::DeviceUnlock),
        lifetime: Lifetime::Start,
        rotation: Rotation::Itself("derived again at every start"),
        revocation: "with the device's unlock key",
        loss: "derived again from the device's unlock key, which its escrow keeps",
    },
    /// The key the machine record's copies are tagged under (decision 0304
    /// §3): derived from the device's unlock key at every start (`atomos
    /// machine record`), kept nowhere, so that only a start whose vault
    /// opened tags or verifies a copy.
    MachineRecord = "machine-record" => KeyRow {
        what: "the key of the machine record's tags",
        class: Class::SymmetricAuthentication,
        holder: Holder::Machine,
        home: Home::Memory,
        kept: &[Place::Memory],
        copies: &[],
        moving: None,
        purpose: Purpose::Mac,
        origin: Origin::Derived(KeyKind::DeviceUnlock),
        lifetime: Lifetime::Start,
        rotation: Rotation::Itself("derived again at every start"),
        revocation: "with the device's unlock key",
        loss: "derived again from the device's unlock key, which its escrow keeps",
    },
    /// The project's CA root (Q-134, Q-485): in its compartment
    /// `signing/ca_root` of the project's vault alone, on no machine
    /// (roadmap M4.59).
    InternalRoot = "internal-root" => KeyRow {
        what: "the project's CA root",
        class: Class::Certification,
        holder: Holder::Project,
        home: Home::Vault,
        kept: &[Place::SigningCompartment],
        copies: &[],
        moving: None,
        purpose: Purpose::InternalCertificates,
        origin: Origin::Made,
        lifetime: Lifetime::Days(super::INTERNAL_CERTIFICATES.root_days),
        rotation: Rotation::Command {
            words: "key rotate ca-root",
            given: "then the machines it names built again",
        },
        revocation: "rotated, and the machines built again",
        loss: VAULT_ENTRY_LOST,
    },
    /// A machine's issuing intermediate (Q-485, roadmap M4.59): issued by
    /// the root at the machine's build for ninety days, kept in the
    /// project's vault and that machine's alone, where its keyring issues
    /// its servers' certificates from it -- a named debt against Q-489
    /// until it is born in the machine's TPM (decision 0392).
    IssuingIntermediate = "issuing-intermediate" => KeyRow {
        what: "a machine's issuing intermediate",
        class: Class::Certification,
        holder: Holder::Machine,
        home: Home::Tpm,
        kept: &[Place::ProjectVault, Place::MachineVault],
        copies: &[],
        moving: Some(
            "decision 0392 and roadmap M4.207: born in the machine's TPM and issued \
             against its attestation",
        ),
        purpose: Purpose::InternalCertificates,
        origin: Origin::Made,
        lifetime: Lifetime::Days(super::INTERNAL_CERTIFICATES.issuing_days),
        rotation: Rotation::Itself(
            "issued again by a build of its machine in its last sixty days, which an update \
             delivers, and with the root rotated",
        ),
        revocation: "the root rotated",
        loss: "issued again by the machine's next build",
    },
    /// An intermediate of the project's CA its key forgotten once it has
    /// signed: issued by the build for a machine's clients' certificates,
    /// and at a router pair member's start for its peers'.
    Intermediate = "intermediate" => KeyRow {
        what: "an intermediate of the project's CA",
        class: Class::Certification,
        holder: Holder::Project,
        home: Home::Memory,
        kept: &[Place::Memory],
        copies: &[],
        moving: None,
        purpose: Purpose::InternalCertificates,
        origin: Origin::Made,
        lifetime: Lifetime::Run,
        rotation: Rotation::Itself(
            "issued anew by every build for its clients, and at every start of a router pair's \
             member",
        ),
        revocation: "the root rotated",
        loss: "issued again at the next start or build",
    },
    /// A machine's TLS server certificate's key, issued at its start.
    ServerCertificate = "server-certificate" => KeyRow {
        what: "a machine's TLS server certificate's key",
        class: Class::Authentication,
        holder: Holder::Machine,
        home: Home::Memory,
        kept: &[Place::Memory],
        copies: &[],
        moving: None,
        purpose: Purpose::InternalCertificates,
        origin: Origin::Made,
        lifetime: Lifetime::Start,
        rotation: Rotation::Itself("issued anew at every start"),
        revocation: "the root rotated",
        loss: MADE_AT_START,
    },
    /// The authority of a router pair's DHCP failover (decision 0128).
    PairAuthority = "pair-authority" => KeyRow {
        what: "a router pair's authority",
        class: Class::Certification,
        holder: Holder::RouterPair,
        home: Home::Tpm,
        kept: &[Place::ProjectVault, Place::MachineVault],
        copies: &[],
        moving: Some(
            "roadmap M4.59 as changed 2026-12-22 (10.2 (b)): a name-constrained \
             intermediate for the pair, which Kea 2.6.3 refused as its anchor -- the \
             owner's again (decision 0392, item 5)",
        ),
        purpose: Purpose::InternalCertificates,
        origin: Origin::Made,
        lifetime: Lifetime::Days(super::INTERNAL_CERTIFICATES.root_days),
        rotation: Rotation::Command {
            words: "key rotate pair-authority",
            given: "`--of` the pair's name, and both members built again",
        },
        revocation: "rotated, and both members built again",
        loss: VAULT_ENTRY_LOST,
    },
    /// A router pair member's certificate's key, issued by its pair's
    /// authority.
    PairMember = "pair-member" => KeyRow {
        what: "a router pair member's certificate's key",
        class: Class::Authentication,
        holder: Holder::Machine,
        home: Home::Undecided {
            question: "kept in the runtime vault, which Q-489's three homes do not name",
        },
        kept: &[Place::RuntimeVault],
        copies: &[],
        moving: None,
        purpose: Purpose::InternalCertificates,
        origin: Origin::Made,
        lifetime: Lifetime::Rotated,
        rotation: Rotation::Command {
            words: "key rotate pair-authority",
            given: "`--of` the pair's name: its authority made anew, the member's issued again",
        },
        revocation: "the pair's authority rotated",
        loss: "issued again by the pair's authority",
    },
    /// The authorities of a site's cluster (decision 0148).
    ClusterAuthority = "cluster-authority" => KeyRow {
        what: "a site's cluster's authorities",
        class: Class::Certification,
        holder: Holder::Cluster,
        home: Home::Vault,
        kept: &[Place::ProjectVault],
        copies: &[Place::MachineVault],
        moving: None,
        purpose: Purpose::InternalCertificates,
        origin: Origin::Made,
        lifetime: Lifetime::Life,
        rotation: Rotation::Planned(
            "kept for the cluster's life: a rotation of its own is roadmap M18.13",
        ),
        revocation: "the cluster made anew",
        loss: VAULT_ENTRY_LOST,
    },
    /// The key a site's cluster signs its service accounts' tokens with.
    ClusterServiceAccount = "cluster-service-account" => KeyRow {
        what: "the key a cluster signs its service accounts' tokens with",
        class: Class::Signature,
        holder: Holder::Cluster,
        home: Home::Vault,
        kept: &[Place::ProjectVault],
        copies: &[Place::MachineVault],
        moving: None,
        purpose: Purpose::InternalCertificates,
        origin: Origin::Made,
        lifetime: Lifetime::Life,
        rotation: Rotation::Planned(
            "kept for the cluster's life: a rotation of its own is roadmap M18.13",
        ),
        revocation: "the cluster made anew",
        loss: VAULT_ENTRY_LOST,
    },
    /// The token a member joins a site's cluster with.
    ClusterToken = "cluster-token" => KeyRow {
        what: "the token a member joins a cluster with",
        class: Class::SharedSecret,
        holder: Holder::Cluster,
        home: Home::Vault,
        kept: &[Place::ProjectVault],
        copies: &[Place::MachineVault],
        moving: None,
        purpose: Purpose::Passphrases,
        origin: Origin::Made,
        lifetime: Lifetime::Life,
        rotation: Rotation::Planned(
            "kept for the cluster's life: a rotation of its own is roadmap M18.13",
        ),
        revocation: "the cluster made anew",
        loss: VAULT_ENTRY_LOST,
    },
    /// The key of a client certificate a site's cluster issues a program
    /// of atomos's, named within atomos's namespace (`Cluster::user`).
    ClusterUser = "cluster-user" => KeyRow {
        what: "the key a program of atomos's is a user of a cluster's by",
        class: Class::Authentication,
        holder: Holder::Machine,
        home: Home::Tpm,
        kept: &[Place::MachineVault],
        copies: &[],
        moving: Some(
            "Q-489: every machine and service identity a TPM-born key (roadmap M4.209)",
        ),
        purpose: Purpose::InternalCertificates,
        origin: Origin::Made,
        lifetime: Lifetime::Days(super::INTERNAL_CERTIFICATES.intermediate_days),
        rotation: Rotation::Itself("issued again"),
        revocation: "the cluster made anew",
        loss: VAULT_ENTRY_LOST,
    },
    /// The key of the certificate a machine ships its journal with
    /// (roadmap M7.5).
    TelemetryClient = "telemetry-client" => KeyRow {
        what: "the key a machine ships its journal with",
        class: Class::Authentication,
        holder: Holder::Machine,
        home: Home::Tpm,
        kept: &[Place::ProjectVault, Place::MachineVault],
        copies: &[],
        moving: Some(
            "Q-489: every machine and service identity a TPM-born key (roadmap M4.209)",
        ),
        purpose: Purpose::InternalCertificates,
        origin: Origin::Made,
        lifetime: Lifetime::Days(super::INTERNAL_CERTIFICATES.intermediate_days),
        rotation: Rotation::Itself("issued again by the build in its last days"),
        revocation: "the root rotated",
        loss: VAULT_ENTRY_LOST,
    },
    /// The key a machine's receiver of pushed versions answers with
    /// (decision 0098).
    Receiver = "receiver" => KeyRow {
        what: "the key a machine's receiver of pushed versions answers with",
        class: Class::Authentication,
        holder: Holder::Machine,
        home: Home::Tpm,
        kept: &[Place::ProjectVault, Place::MachineVault],
        copies: &[],
        moving: Some(
            "Q-489: every machine and service identity a TPM-born key (roadmap M4.209)",
        ),
        purpose: Purpose::InternalCertificates,
        origin: Origin::Made,
        lifetime: Lifetime::Rotated,
        rotation: Rotation::Command {
            words: "key rotate receiver",
            given: "`--of` the machine, and the machine built again",
        },
        revocation: "rotated: `atomos publish` takes the machine by the new key alone",
        loss: VAULT_ENTRY_LOST,
    },
    /// The project's SSH host authority (decision 0268).
    SshHostAuthority = "ssh-host-authority" => KeyRow {
        what: "the project's SSH host authority",
        class: Class::Certification,
        holder: Holder::Project,
        home: Home::Vault,
        kept: &[Place::ProjectVault],
        copies: &[],
        moving: None,
        purpose: Purpose::SshSignatures,
        origin: Origin::Made,
        lifetime: Lifetime::Rotated,
        rotation: Rotation::Command {
            words: "key rotate ssh-host-authority",
            given: "then `atomos key retire ssh-host-authority` ends the transition",
        },
        revocation: "`atomos key retire ssh-host-authority` after a rotation",
        loss: VAULT_ENTRY_LOST,
    },
    /// A machine's SSH host key.
    SshHost = "ssh-host" => KeyRow {
        what: "a machine's SSH host key",
        class: Class::Authentication,
        holder: Holder::Machine,
        home: Home::Tpm,
        kept: &[Place::RuntimeVault, Place::TpmSealed],
        copies: &[],
        moving: Some(
            "D-20261230-0055: kept and sealed, never born in the TPM; brought back by the seal \
             opened again or from its copy in the project's one vault (roadmap M4.54, \
             06-hostkeyhandback)",
        ),
        purpose: Purpose::SshSignatures,
        origin: Origin::Program("ssh-keygen, on the machine's first start"),
        lifetime: Lifetime::Life,
        rotation: Rotation::Never(
            "a machine's identity never changes by itself (D-20261230-0055); a key replaced on \
             purpose is certified by the project's authority (decision 0268)",
        ),
        revocation: "`atomos ssh revoke`",
        loss: "never made anew by a start where one was kept (D-20261230-0055): the seal opened \
               again, or the copy in the project's one vault",
    },
    /// The server key of a `WireGuard` access to a network (Q-132).
    WireGuardAccess = "wireguard-access" => KeyRow {
        what: "the server key of a WireGuard access",
        class: Class::KeyAgreement,
        holder: Holder::Machine,
        home: Home::Undecided {
            question: "D-20261222-2218: made on the device, never in the vault; where the \
                       device keeps it at rest no decision says",
        },
        kept: &[Place::ProjectVault, Place::MachineVault],
        copies: &[],
        moving: None,
        purpose: Purpose::WireGuard,
        origin: Origin::Made,
        lifetime: Lifetime::Rotated,
        rotation: Rotation::Command {
            words: "key rotate wireguard",
            given: "`--of` the network's name, and its peers given the new key",
        },
        revocation: "rotated",
        loss: VAULT_ENTRY_LOST,
    },
    /// The key of one end of a `WireGuard` link between two machines
    /// (Q-274).
    WireGuardLink = "wireguard-link" => KeyRow {
        what: "one end's key of a WireGuard link",
        class: Class::KeyAgreement,
        holder: Holder::Machine,
        home: Home::Memory,
        kept: &[Place::ProjectVault, Place::MachineVault],
        copies: &[],
        moving: Some(
            "D-20261222-2218 and D-20261224-1337: made at every start, kept in memory and \
             the kernel alone (roadmap M4.58, 04-hostkeytpm)",
        ),
        purpose: Purpose::WireGuard,
        origin: Origin::Made,
        lifetime: Lifetime::Rotated,
        rotation: Rotation::Command {
            words: "key rotate wireguard",
            given: "`--of` the link's name, and both ends built again",
        },
        revocation: "rotated",
        loss: VAULT_ENTRY_LOST,
    },
    /// A foreign device's `WireGuard` key, made by the build where its
    /// peer says `generate`.
    WireGuardPeer = "wireguard-peer" => KeyRow {
        what: "a foreign device's WireGuard key",
        class: Class::KeyAgreement,
        holder: Holder::Device,
        home: Home::Person,
        kept: &[Place::KeysDirectory],
        copies: &[],
        moving: Some(
            "Q-487: shown to the device's person once, never stored (roadmap M18.39, \
             01-wireguardpeers)",
        ),
        purpose: Purpose::WireGuard,
        origin: Origin::Made,
        lifetime: Lifetime::Rotated,
        rotation: Rotation::Command {
            words: "build",
            given: "after its file is taken out of the keys directory",
        },
        revocation: "the peer removed from the configuration",
        loss: "a new one made, and the device given it",
    },
    /// An account's SSH key, made by the build where its `keys` say
    /// `generate`.
    AccountSsh = "account-ssh" => KeyRow {
        what: "an account's SSH key the build makes",
        class: Class::Authentication,
        holder: Holder::Person,
        home: Home::Undecided {
            question: "never in the project's vault (the coordinator, 2026-12-24 13:00); its \
                       home stays the question of archreview-r11 and the personal secrets",
        },
        kept: &[Place::KeysDirectory],
        copies: &[],
        moving: None,
        purpose: Purpose::SshSignatures,
        origin: Origin::Made,
        lifetime: Lifetime::Rotated,
        rotation: Rotation::Command {
            words: "build",
            given: "after its file is taken out of the keys directory",
        },
        revocation: "`keys: [generate]` taken out of the account",
        loss: "a new one made by the next build",
    },
    /// The host key a backup endpoint answers with (Q-454).
    BackupHost = "backup-host" => KeyRow {
        what: "the host key a backup endpoint answers with",
        class: Class::Authentication,
        holder: Holder::Machine,
        home: Home::Tpm,
        kept: &[Place::ProjectVault, Place::MachineVault],
        copies: &[],
        moving: Some(
            "Q-489: every machine and service identity a TPM-born key (roadmap M4.209)",
        ),
        purpose: Purpose::SshSignatures,
        origin: Origin::Made,
        lifetime: Lifetime::Rotated,
        rotation: Rotation::Command {
            words: "key rotate backup",
            given: "`--of` its entry, and both ends built again",
        },
        revocation: "rotated",
        loss: VAULT_ENTRY_LOST,
    },
    /// The key a hub pulls its site's backups with (Q-454).
    BackupPull = "backup-pull" => KeyRow {
        what: "the key a hub pulls its site's backups with",
        class: Class::Authentication,
        holder: Holder::Machine,
        home: Home::Tpm,
        kept: &[Place::ProjectVault, Place::MachineVault],
        copies: &[],
        moving: Some(
            "D-20261230-0225: no TPM key; made on the machine, kept and sealed like the SSH \
             host key, its public half bound by the device's proof (roadmap M18.48, \
             04-pushproof2)",
        ),
        purpose: Purpose::SshSignatures,
        origin: Origin::Made,
        lifetime: Lifetime::Rotated,
        rotation: Rotation::Command {
            words: "key rotate backup",
            given: "`--of` its entry, and both ends built again",
        },
        revocation: "rotated",
        loss: VAULT_ENTRY_LOST,
    },
    /// The key a machine fetches its backups back with (Q-454).
    BackupRestore = "backup-restore" => KeyRow {
        what: "the key a machine fetches its backups back with",
        class: Class::Authentication,
        holder: Holder::Machine,
        home: Home::Tpm,
        kept: &[Place::ProjectVault, Place::MachineVault],
        copies: &[],
        moving: Some(
            "D-20261230-0225: no TPM key; made on the machine, kept and sealed like the SSH \
             host key, its public half bound by the device's proof (roadmap M18.48, \
             04-pushproof2)",
        ),
        purpose: Purpose::SshSignatures,
        origin: Origin::Made,
        lifetime: Lifetime::Rotated,
        rotation: Rotation::Command {
            words: "key rotate backup",
            given: "`--of` its entry, and both ends built again",
        },
        revocation: "rotated",
        loss: VAULT_ENTRY_LOST,
    },
    /// The key a machine signs its snapshots with (Q-454).
    BackupSigner = "backup-signer" => KeyRow {
        what: "the key a machine signs its snapshots with",
        class: Class::Signature,
        holder: Holder::Machine,
        home: Home::Tpm,
        kept: &[Place::ProjectVault, Place::MachineVault],
        copies: &[],
        moving: Some(
            "Q-489: every machine and service identity a TPM-born key (roadmap M4.209)",
        ),
        purpose: Purpose::SshSignatures,
        origin: Origin::Made,
        lifetime: Lifetime::Rotated,
        rotation: Rotation::Command {
            words: "key rotate backup",
            given: "`--of` its entry, and both ends built again",
        },
        revocation: "rotated",
        loss: VAULT_ENTRY_LOST,
    },
    /// The project's backup key pair (Q-397): what a machine a hub backs up
    /// deposits its pools' keys to, wrapped by the vault's recipient wrap.
    BackupKey = "backup-key" => KeyRow {
        what: "the project's backup key pair, which machines deposit their pools' keys to",
        class: Class::KeyAgreement,
        holder: Holder::Project,
        home: Home::Vault,
        kept: &[Place::ProjectVault],
        copies: &[],
        moving: None,
        purpose: Purpose::Signature,
        origin: Origin::Made,
        lifetime: Lifetime::Rotated,
        rotation: Rotation::Planned(
            "made anew in the act that removes a holder of `full` or replaces the recovery key, \
             every pair it had kept to open what was deposited to it (roadmap M18.23)",
        ),
        revocation: "made anew as a holder of `full` leaves, once roadmap M18.23 wires it",
        loss: "every deposit to it opens no more: the next build makes a new pair, which every \
               machine built again deposits its keys to",
    },
    /// The Secure Boot db key the build signs a project's images with
    /// (Q-405).
    SecureBootDb = "secure-boot-db" => KeyRow {
        what: "the Secure Boot db key",
        class: Class::Signature,
        holder: Holder::Project,
        home: Home::Excepted {
            decision: "Q-489 as amended 2026-12-20 (R-23)",
            until: "L2 holds on real firmware",
        },
        kept: &[Place::KeysDirectory],
        copies: &[],
        moving: None,
        purpose: Purpose::SecureBoot,
        origin: Origin::Made,
        lifetime: Lifetime::Life,
        rotation: Rotation::Planned("the key sets of roadmap M4.26"),
        revocation: "its certificate taken out of every machine's db",
        loss: "a machine is enrolled anew with a new key",
    },
    /// The key a machine's images sign their PCR policy with (decision
    /// 0065).
    PcrPolicy = "pcr-policy" => KeyRow {
        what: "a machine's PCR policy key",
        class: Class::Signature,
        holder: Holder::Machine,
        home: Home::Excepted {
            decision: "Q-489 as amended 2026-12-20 (R-23)",
            until: "L2 holds on real firmware",
        },
        kept: &[Place::KeysDirectory],
        copies: &[],
        moving: None,
        purpose: Purpose::PcrPolicyKey,
        origin: Origin::Made,
        lifetime: Lifetime::Life,
        rotation: Rotation::Planned(
            "never replaced today; rotated at every update by roadmap M4.27",
        ),
        revocation: "the machine's secrets sealed again under a new key",
        loss: "the machine's sealed secrets opened by its recovery path once and sealed again \
               under a key `atomos key create pcr-policy --machine` makes",
    },
    /// The key in a machine's TPM that anchors its journal.
    JournalAnchor = "journal-anchor" => KeyRow {
        what: "the key in a machine's TPM that anchors its journal",
        class: Class::Signature,
        holder: Holder::Machine,
        home: Home::Tpm,
        kept: &[Place::TpmWrapped],
        copies: &[],
        moving: None,
        purpose: Purpose::Tpm,
        origin: Origin::Program("the machine's TPM"),
        lifetime: Lifetime::Life,
        rotation: Rotation::Itself("made anew in the TPM where its blob is lost"),
        revocation: "the TPM cleared",
        loss: "made anew in the TPM",
    },
    /// A person's editor key, the one the key the editor tags what it writes
    /// for them under is derived from (decision 0101). Its purpose is the
    /// MAC it is kept for, though no MAC is made under it itself.
    EditorJournal = "editor-journal" => KeyRow {
        what: "a person's editor key",
        class: Class::SymmetricAuthentication,
        holder: Holder::Person,
        home: Home::Person,
        kept: &[Place::PersonHome],
        copies: &[],
        moving: None,
        purpose: Purpose::Mac,
        origin: Origin::Made,
        lifetime: Lifetime::Life,
        rotation: Rotation::Itself("made anew where its file is removed"),
        revocation: "its file removed",
        loss: "made anew; what it tagged is no longer taken as atomos's",
    },
    /// The key the editor tags what it writes for a person under: derived
    /// from the person's editor key under `atomos edit tag` wherever the
    /// editor writes or recovers, and kept nowhere (decision 0101).
    EditorJournalTag = "editor-journal-tag" => KeyRow {
        what: "the key the editor tags what it writes for a person under",
        class: Class::SymmetricAuthentication,
        holder: Holder::Person,
        home: Home::Memory,
        kept: &[Place::Memory],
        copies: &[],
        moving: None,
        purpose: Purpose::Mac,
        origin: Origin::Derived(KeyKind::EditorJournal),
        lifetime: Lifetime::Run,
        rotation: Rotation::Itself("derived again wherever the editor writes or recovers"),
        revocation: "with the person's editor key",
        loss: "derived again from the person's editor key",
    },
    /// The key a person's secrets are sealed under by atomos's Secret
    /// Service (decision 0242).
    SecretService = "secret-service" => KeyRow {
        what: "the key a person's secrets are sealed under by the Secret Service",
        class: Class::KeyWrapping,
        holder: Holder::Person,
        home: Home::Person,
        kept: &[Place::PersonHome],
        copies: &[],
        moving: None,
        purpose: Purpose::LongLivedAead,
        origin: Origin::Made,
        lifetime: Lifetime::Life,
        rotation: Rotation::Planned(
            "not rotated; wrapped by the person's password and their TPM by roadmap M6.27",
        ),
        revocation: "its file removed, with the secrets sealed under it",
        loss: "the person's secrets lost with it",
    },
    /// The key of a person's synchronised or local collection, one for each
    /// generation (decision 0316 point 4): each entry is sealed under a key
    /// derived from it for that entry alone (`crate::one_seal`).
    Collection = "collection" => KeyRow {
        what: "the key of a person's collection, one for each generation",
        class: Class::DataEncryption,
        holder: Holder::Person,
        home: Home::Person,
        kept: &[Place::Collection],
        copies: &[],
        moving: None,
        purpose: Purpose::OneTimeAead,
        origin: Origin::Made,
        lifetime: Lifetime::Rotated,
        rotation: Rotation::Itself(
            "a new generation as a device leaves the person's roster or their root is replaced, \
             every live entry sealed again under it",
        ),
        revocation: "a new generation, wrapped to the devices that remain",
        loss: "wrapped to every device of the person and their recovery key: lost only with all \
               of them",
    },
    /// The key of the MAC a QUIC endpoint makes its stateless reset tokens
    /// with (RFC 9000 section 10.3), drawn for each endpoint
    /// (`atomos_quic::EndpointConfig`).
    QuicReset = "quic-reset" => KeyRow {
        what: "the key of a QUIC endpoint's stateless reset tokens",
        class: Class::SymmetricAuthentication,
        holder: Holder::Machine,
        home: Home::Memory,
        kept: &[Place::Memory],
        copies: &[],
        moving: None,
        purpose: Purpose::Mac,
        origin: Origin::Made,
        lifetime: Lifetime::Start,
        rotation: Rotation::Itself("drawn anew for each endpoint"),
        revocation: "the endpoint ended",
        loss: MADE_AT_START,
    },
    /// The key of the MAC a QUIC endpoint's own connection IDs carry,
    /// drawn for each endpoint (`atomos_quic::EndpointConfig`).
    QuicConnectionId = "quic-connection-id" => KeyRow {
        what: "the key of the MAC in a QUIC endpoint's own connection IDs",
        class: Class::SymmetricAuthentication,
        holder: Holder::Machine,
        home: Home::Memory,
        kept: &[Place::Memory],
        copies: &[],
        moving: None,
        purpose: Purpose::Mac,
        origin: Origin::Made,
        lifetime: Lifetime::Start,
        rotation: Rotation::Itself("drawn anew for each endpoint"),
        revocation: "the endpoint ended",
        loss: MADE_AT_START,
    },
    /// The key a QUIC server seals its Retry tokens under (RFC 9000
    /// section 8.1.2), by atomos's one seal, drawn for each server
    /// (`atomos_quic::ServerConfig`).
    QuicRetryToken = "quic-retry-token" => KeyRow {
        what: "the key a QUIC server seals its Retry tokens under",
        class: Class::DataEncryption,
        holder: Holder::Machine,
        home: Home::Memory,
        kept: &[Place::Memory],
        copies: &[],
        moving: None,
        purpose: Purpose::LongLivedAead,
        origin: Origin::Made,
        lifetime: Lifetime::Start,
        rotation: Rotation::Itself("drawn anew for each server"),
        revocation: "the server ended",
        loss: MADE_AT_START,
    },
    /// A key of the test world's, made for a run: its clock's, under the
    /// world's authority, Ed25519 as the world's zone is (RFC 8080), and
    /// trusted by a test image alone.
    TestWorld = "test-world" => KeyRow {
        what: "a key of the test world, whose zone and clock a test image alone trusts",
        class: Class::Authentication,
        holder: Holder::Test,
        home: Home::Memory,
        kept: &[Place::Memory],
        copies: &[],
        moving: None,
        purpose: Purpose::Signature,
        origin: Origin::Made,
        lifetime: Lifetime::Run,
        rotation: Rotation::Itself("made for each run"),
        revocation: "trusted by a test image alone",
        loss: "nothing: it ends with its run",
    },
    /// A key of a server a test stands for one run -- a TLS server, a time
    /// server -- whose certificate the test alone trusts.
    TestServer = "test-server" => KeyRow {
        what: "a key of a server a test stands for one run",
        class: Class::Authentication,
        holder: Holder::Test,
        home: Home::Memory,
        kept: &[Place::Memory],
        copies: &[],
        moving: None,
        purpose: Purpose::InternalCertificates,
        origin: Origin::Made,
        lifetime: Lifetime::Run,
        rotation: Rotation::Itself("made for each run"),
        revocation: "trusted by the test that stands it alone",
        loss: "nothing: it ends with its run",
    },
    /// The account key a test's client signs its ACME requests with
    /// against the reference authority (`atomos_acme::harness`): ECDSA
    /// P-384, as a machine's account key with the internal CA is, and known
    /// to that authority alone, for one run.
    TestAcmeAccount = "test-acme-account" => KeyRow {
        what: "the account key a test's ACME client signs with for one run",
        class: Class::Authentication,
        holder: Holder::Test,
        home: Home::Memory,
        kept: &[Place::Memory],
        copies: &[],
        moving: None,
        purpose: Purpose::InternalCertificates,
        origin: Origin::Made,
        lifetime: Lifetime::Run,
        rotation: Rotation::Itself("made for each run"),
        revocation: "known to the test's authority alone",
        loss: "nothing: it ends with its run",
    },
    /// The key a fuzz target makes for its process, one the input cannot
    /// have signed with (`read_jose_jws`): ECDSA P-384, as a test's
    /// server's is, made for each process and known to no one else.
    FuzzTarget = "fuzz-target" => KeyRow {
        what: "a fuzz target's key for its process, one its input cannot have signed with",
        class: Class::Authentication,
        holder: Holder::Test,
        home: Home::Memory,
        kept: &[Place::Memory],
        copies: &[],
        moving: None,
        purpose: Purpose::InternalCertificates,
        origin: Origin::Made,
        lifetime: Lifetime::Run,
        rotation: Rotation::Itself("made for each process"),
        revocation: "known to the fuzz target alone",
        loss: "nothing: it ends with its process",
    },
}

/// How many years an administrator's own key is good for from the day it
/// was made, unless the configuration says otherwise (Q-389): what
/// `atomos_vault::administrator::YEARS` is, and `atomos key rotate administrator` renews.
pub const ADMINISTRATOR_YEARS: i64 = 1;

#[cfg(test)]
mod tests {
    use super::{Algorithm, Home, KeyKind, Place};
    use crate::key::{Kind, PrivateKey, RsaBits};

    #[expect(
        clippy::disallowed_types,
        reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
    )]
    #[test]
    fn a_probe_is_a_test_s_key_of_the_algorithm_it_names_kept_nowhere() {
        // Verifies: M4.62 (a key is made by its kind) and the review's
        // finding 3: a test's key of an algorithm it names is made by
        // `KeyKind::probe`, of that algorithm, and lives nowhere at rest.
        // Class: P.
        // Technique: partition of the algorithms (oracle: the algorithm
        // named).
        for kind in [Kind::Ed25519, Kind::EcdsaP384, Kind::Rsa(RsaBits::B2048)] {
            let probe = KeyKind::probe(kind);
            assert_eq!(probe.algorithm(), Some(Algorithm::Key(kind)));
            assert_eq!(probe.word(), "probe");
            assert_eq!(probe.row().home, Home::Memory);
            assert_eq!(probe.row().kept, [Place::Memory]);
            assert!(probe.is_made());
            let KeyKind::Probe(probed) = probe else {
                panic!("{probe:?}");
            };
            assert_eq!(probed.kind(), kind);
            let made = PrivateKey::made(probe).expect("made");
            assert_eq!(made.kind(), Some(kind));
        }
    }
}
