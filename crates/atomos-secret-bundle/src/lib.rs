// SPDX-License-Identifier: Apache-2.0

//! The image's secret bundle (roadmap M8.14; Q-484; decision 0379 item
//! 16): what atomos Setup needs of the project's secrets and of its
//! register to install one machine, on the installer medium beside the
//! machine's settings, encrypted to the keys of the administrators who may
//! install it and opened at installation by one of them -- never typed on
//! the machine, and never in clear on a medium.
//!
//! **What it carries** ([`Contents`]): when it was written, the project's
//! contact key (roadmap M8.14: Setup carries it into the machine's runtime
//! vault and nowhere else), and the register's state
//! ([`State`]): its newest certified checkpoint, the acts of the
//! restrictions in force and the acts that make the administrator list --
//! never an act the register has not logged, and never the device
//! inventory -- and the disks the administrator named to be erased, by
//! their serials, which Setup takes in place of a name typed at its
//! console for that installation alone. Setup binds the checkpoint into the admission it signs, so
//! that the register's writer refuses an admission made against a state it
//! never certified, and warns where the state is older than a day
//! ([`Contents::age`]).
//!
//! **How it is encrypted.** The bundle's own key -- 32 bytes from the
//! machine's randomness -- is wrapped to every recipient by the policy's
//! one key-wrapping suite, HPKE with MLKEM1024-P384, HKDF-SHA384 and
//! AES-256-GCM in base mode ([`atomos_cryptography::hpke`]), its `info`
//! binding the wrap to the project and the machine; the contents are sealed
//! under that key by atomos's one seal ([`atomos_cryptography::seal`],
//! AES-256-GCM-SIV), bound to every byte before them. No second scheme: the
//! key is wrapped the one way atomos wraps a key to its holders, and the
//! contents sealed the one way atomos seals under a key. A recipient is
//! found by trying each wrap with the holder's key, so that the bundle
//! does not say whose keys it is encrypted to.
//!
//! **Who wrote it.** Encryption to a public key says nothing of who
//! encrypted: anyone who knows the recipients' public keys can write a
//! bundle that opens for them. So the administrator who writes it signs
//! its names and its contents with their key ([`sealed`]'s `writer`), and
//! the signature is sealed with the contents, so that the bundle does not
//! say who wrote it either; Setup opens a bundle only where its writer's key
//! is one it trusts -- the image's administrator list (decision 0379 item
//! 15; [`Sealed::open`]'s `trusted`) -- and one the list the bundle carries
//! holds admitted. Without it, the disks named to be erased, the
//! restrictions and the list would be anyone's to write.
//!
//! ```text
//! atomos-secret-bundle
//! project office
//! machine laptop-7
//! recipients 2
//! <for each recipient: the encapsulated key, then the bundle's key sealed to it>
//! <the contents sealed under the bundle's key: nonce, ciphertext, tag>
//! ```
//!
//! The contents, sealed, are big-endian binary: the writer's signature
//! (its armoured text), the time written (seconds since the epoch, `u64`),
//! the contact key (32 bytes), the checkpoint's text, then the
//! administrator list's acts, the restrictions' acts and the serials of the
//! disks named to be erased, each a `u32` count of texts and each text a
//! `u32` length and its bytes. The signature is over the digest of every
//! byte before the sealed contents and of every byte of them after it
//! ([`WRITTEN_BY`]).
//!
//! [`read`] takes a bundle strictly and within bounds before anything is
//! opened: a bundle of another project or another machine is refused by
//! its first lines, one cut short -- a stick taken out while it was read --
//! by its length, and one changed anywhere by its seal.
//!
//! [`admission`] makes the act Setup signs from what the bundle opened:
//! the register's checkpoint it carried, the key held to its list, the
//! TPM's quote over every other line (roadmap M8.14).
//!
//! The age Setup warns by is the time the bundle was written, not the time
//! its checkpoint was signed: the writer reads the register when it writes
//! the bundle, so that the two are the same moment, and a bundle written
//! long after the register was last read is one its writer chose to write
//! so.
//!
//! It is a crate of its own, beside the installer's core rather than in
//! it, so that no secret passes through the installer (§5): `atomos
//! installer write` is to write a bundle, and atomos Setup to open it.
//!
//! ```
//! use atomos_secret_bundle::{Age, Malformed, STALE, read};
//!
//! // A register's state a day old is fresh; a second more, and Setup warns.
//! assert_eq!(Age::of(0, STALE), Age::Fresh);
//! assert_eq!(Age::of(0, STALE + 1), Age::Stale { seconds: STALE + 1 });
//! // A bundle that ends after its first lines was cut short: refused
//! // before anything is opened.
//! let cut = b"atomos-secret-bundle\nproject office\nmachine laptop-7\nrecipients 1\n";
//! assert_eq!(
//!     read(cut),
//!     Err(Malformed::Short {
//!         size: cut.len(),
//!         recipients: 1
//!     })
//! );
//! ```

#![forbid(unsafe_code)]

use atomos_brake::kept::NAME;
use atomos_cryptography::hpke::{
    self, ENCAPSULATED_KEY, EncapsulatedKey, PrivateKey, PublicKey, RecipientContext, SenderContext,
};
use atomos_cryptography::seal;
use atomos_dns::name::is_name;
use atomos_register::act;
use atomos_register::standing::Standing;
use atomos_secret::{KEY, Key};
use atomos_vault::administrator::{self, Signature};

pub use state::{Age, Enrolling, STALE, State, Unread, enrolling, recipients};

pub mod admission;
mod state;

/// Its first line: the format's name alone, as no number of a form is
/// written before 1.0 (Q-535).
pub const FIRST_LINE: &str = "atomos-secret-bundle";

/// The most recipients a bundle is encrypted to.
pub const RECIPIENTS: usize = 64;

/// The most bytes of a bundle a reader takes: room for some thousands of
/// restrictions in force, its contents opened whole into secret memory.
pub const LARGEST: usize = 4 << 20;

/// What every wrap of the bundle's key is made under, before the project
/// and the machine: no wrap of another use of the suite opens as one.
const INFO: &[u8] = b"atomos secret bundle\n";

/// What the writer's signature is made over: the digest, framed in this
/// domain, of every byte of the bundle before its sealed contents -- its
/// first lines and every wrap, so that a recipient who wraps the key anew
/// to someone else makes a bundle its writer never signed -- and of its
/// contents after the signature; no other signature of the
/// administrator's is one over a bundle. Its namespace is the format's
/// name, [`FIRST_LINE`].
pub const WRITTEN_BY: &str = "atomos secret bundle written by";

/// The longest text of the writer's signature a bundle carries: an
/// Ed25519 signature's armour is some 300 bytes.
const SIGNATURE: usize = 1024;

/// One recipient's wrap: the encapsulated key, then the bundle's key sealed
/// to it with its tag.
const STANZA: usize = ENCAPSULATED_KEY + KEY + hpke::TAG;

/// What is laid out before the contents' text: the time written and the
/// contact key.
const FIXED: usize = 8 + KEY;

/// The most disks a bundle names to be erased.
pub const ERASABLE: usize = 64;

/// The longest serial of a disk a bundle names.
pub const SERIAL: usize = 128;

/// Whether `serial` is a disk's serial as a bundle writes it: printable
/// ASCII without a space, 1 to [`SERIAL`] bytes.
#[must_use]
pub fn is_serial(serial: &str) -> bool {
    !serial.is_empty()
        && serial.len() <= SERIAL
        && serial.bytes().all(|byte| byte.is_ascii_graphic())
}

/// The digest the writer's signature is over: the bundle's bytes before
/// its sealed contents, `header`, and its contents after the signature
/// ([`WRITTEN_BY`]).
fn written_by(header: &[u8], contents: &[u8]) -> [u8; 32] {
    atomos_cryptography::digest::framed(WRITTEN_BY, &[header, contents])
}

/// The contents of a bundle, as Setup opens them.
#[derive(Debug)]
pub struct Contents {
    /// When the bundle was written: seconds since the epoch, by the clock
    /// of the administrator's computer.
    pub written: u64,
    /// The project's contact key (roadmap M8.14).
    pub contact: Key,
    /// The register's state as it was written.
    pub state: State,
    /// The disks the administrator named to be erased, by their serials:
    /// where a disk holds anything, Setup takes this in place of its name
    /// typed at the console -- for this installation alone, and never as a
    /// setting kept on the disk, which would make a consent given once a
    /// lasting one. Setup asks [`Contents::consent`] of each disk.
    pub erasable: Vec<String>,
}

/// Whether a bundle consents to erasing a disk that holds anything
/// ([`Contents::consent`]): where it does not, Setup asks the disk's word
/// typed out, as it asks without a bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Consent {
    /// The bundle names the disk: no word is asked.
    Given,
    /// The bundle does not name the disk.
    Unnamed,
    /// The bundle names the disk, and it holds this machine's
    /// installation: the consent was spent by the installation it allowed.
    Spent,
    /// The bundle names the disk, and its age is not judged a day or less.
    Aged(Age),
}

impl std::fmt::Display for Consent {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Given => formatter.write_str("the bundle names this disk to be erased"),
            Self::Unnamed => formatter.write_str(
                "the bundle does not name this disk to be erased: its word is typed out",
            ),
            Self::Spent => formatter.write_str(
                "the bundle names this disk, and it holds this machine's installation, which the \
                 bundle's consent allowed once: its word is typed out",
            ),
            Self::Aged(age) => write!(
                formatter,
                "the bundle names this disk, and consents only while it is a day old or less: \
                 its word is typed out -- {age}"
            ),
        }
    }
}

atomos_error::error! {
    /// Why no bundle was written.
    #[derive(Debug)]
    pub enum Unwritten {
        /// Nobody to encrypt it to, or more than a bundle carries.
        #[error(
            "a bundle is encrypted to 1 to {RECIPIENTS} administrators' keys, and {count} were given"
        )]
        Recipients {
            /// How many were given.
            count: usize,
        },
        /// A project's or a machine's name that is no name.
        #[error("{0:?} is no name a bundle writes: lowercase letters, digits and dashes")]
        Name(String),
        /// A register's state of another project than the bundle's.
        #[error("the register's state is the project {found}'s, and the bundle is {expected}'s")]
        Project {
            /// The state's.
            found: String,
            /// The bundle's.
            expected: String,
        },
        /// Larger than a bundle is.
        #[error(
            "the bundle would take up to {size} bytes with its writer's signature, and a bundle is at \
             most {LARGEST}"
        )]
        Large {
            /// Its size, its signature counted at the longest.
            size: usize,
        },
        /// A disk named to be erased that a bundle cannot name: no serial, one
        /// named twice, or more than [`ERASABLE`].
        #[error(
            "a bundle names 0 to {ERASABLE} disks to be erased, each by its serial once -- printable \
             ASCII without a space, 1 to {SERIAL} bytes -- and {0:?} is none of them"
        )]
        Erasable(String),
        /// The machine's randomness refused the bundle's key.
        #[error("the bundle's key could not be drawn")]
        Random(#[from] atomos_cryptography::random::Unavailable),
        /// The writer's key made no signature.
        #[error("the bundle could not be signed by its writer's key")]
        Signed(#[source] administrator::Error),
        /// The key-wrapping suite refused.
        #[error("the bundle's key could not be wrapped to an administrator")]
        Wrapped(#[from] atomos_cryptography::Refused),
        /// The seal refused.
        #[error("the bundle's contents could not be sealed")]
        Sealed(#[from] seal::Error),
    }
}

atomos_error::error! {
    /// Why a bundle does not read: before anything is opened.
    #[derive(Debug, PartialEq, Eq)]
    pub enum Malformed {
        /// Longer than a bundle is.
        #[error("the bundle is {size} bytes, and a bundle is at most {LARGEST}")]
        Large {
            /// Its size.
            size: usize,
        },
        /// A first line that is not the one expected there.
        #[error("line {line} of the bundle is not {expected}")]
        Line {
            /// Its number, from one.
            line: usize,
            /// What was expected there.
            expected: &'static str,
        },
        /// Shorter than its recipients and its sealed contents: cut short, as a
        /// stick taken out while it was read leaves it.
        #[error(
            "the bundle ends after {size} bytes, before its {recipients} recipients' keys and its \
             sealed contents: it was cut short -- written or read only in part"
        )]
        Short {
            /// How long it is.
            size: usize,
            /// How many recipients it names.
            recipients: usize,
        },
    }
}

atomos_error::error! {
    /// Why a bundle read does not open for its holder.
    #[derive(Debug, PartialEq, Eq)]
    pub enum Unopened {
        /// Another project's.
        #[error("the bundle is the project {found}'s, and this is {expected}")]
        Project {
            /// The bundle's.
            found: String,
            /// The one expected.
            expected: String,
        },
        /// Another machine's.
        #[error("the bundle is {found}'s, and this machine is {expected}")]
        Machine {
            /// The bundle's.
            found: String,
            /// The one expected.
            expected: String,
        },
        /// No recipient's wrap opens with the key given: another key's bundle,
        /// a key removed before it was written -- or a wrap changed.
        #[error(
            "the bundle is not encrypted to this key: none of its {recipients} administrators' wraps \
             opens with it -- another administrator's key, one removed from the list before the \
             bundle was written, or a bundle changed since"
        )]
        Recipient {
            /// How many recipients it names.
            recipients: usize,
        },
        /// The contents do not open: changed after it was written.
        #[error("the bundle's contents do not open under its key: it was changed after it was written")]
        Changed,
        /// The contents open, and carry no signature of their writer that
        /// holds over them.
        #[error(
            "the bundle carries no signature of its writer over it that holds -- {why}: written by \
             no administrator, or changed by one it was encrypted to"
        )]
        Unsigned {
            /// Why the signature does not hold.
            why: String,
        },
        /// The contents open, signed by a key Setup does not trust.
        #[error(
            "the bundle was written by {fingerprint}, a key not on the image's administrator list: \
             Setup opens a bundle written by one of the project's administrators alone"
        )]
        Untrusted {
            /// The writer's key's fingerprint.
            fingerprint: String,
        },
        /// The administrator list the contents carry is none the register
        /// logged.
        #[error("the bundle's administrator list is none the register logged: {why}")]
        Listed {
            /// The register's refusal of the first act it does not take.
            why: String,
        },
        /// The writer is not admitted on the list the bundle carries.
        #[error(
            "the bundle was written by {fingerprint}, and the administrator list it carries {holds}: \
             only an administrator admitted on it writes a bundle"
        )]
        Writer {
            /// The writer's key's fingerprint.
            fingerprint: String,
            /// What the list says of it.
            holds: String,
        },
        /// The contents open, and are not what a bundle carries: written by no
        /// atomos, as its key opened them.
        #[error("the bundle's contents are not what a bundle carries")]
        Contents(#[from] Unread),
    }
}

/// A bundle as read, its contents still sealed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    /// The project it is of.
    project: String,
    /// The machine it installs.
    machine: String,
    /// The bytes every wrap's `info` names: its first three lines.
    named: usize,
    /// The bytes before the sealed contents, which they are bound to.
    header: usize,
    /// Where the recipients' wraps begin: each its encapsulated key and
    /// the bundle's key sealed to it, up to `header`.
    stanzas: usize,
    /// The bundle as read.
    bytes: Vec<u8>,
}

/// The lines of a bundle's names: its first line, its project, its machine.
fn named(project: &str, machine: &str) -> String {
    format!("{FIRST_LINE}\nproject {project}\nmachine {machine}\n")
}

/// The `info` every wrap of the bundle of `named` lines is made under.
fn info(named: &[u8]) -> Vec<u8> {
    [INFO, named].concat()
}

/// The bundle of `project`'s machine `machine` carrying `contents`,
/// encrypted to each of `recipients` and signed by `writer`, the
/// administrator who writes it: its one writing.
///
/// # Errors
///
/// [`Unwritten`]: no recipient or more than [`RECIPIENTS`], a name that is
/// none, a register's state of another project, a disk named to be erased
/// as a bundle names none, a bundle past [`LARGEST`], and randomness, a
/// cipher or the writer's key that refused.
pub fn sealed(
    (project, machine): (&str, &str),
    contents: &Contents,
    recipients: &[&PublicKey],
    writer: &administrator::PrivateKey,
) -> Result<Vec<u8>, Unwritten> {
    if recipients.is_empty() || recipients.len() > RECIPIENTS {
        return Err(Unwritten::Recipients {
            count: recipients.len(),
        });
    }
    if let Some(name) = [project, machine]
        .into_iter()
        .find(|name| !is_name(name, NAME))
    {
        return Err(Unwritten::Name(name.to_owned()));
    }
    if contents.state.project() != project {
        return Err(Unwritten::Project {
            found: contents.state.project().to_owned(),
            expected: project.to_owned(),
        });
    }
    let erasable = &contents.erasable;
    if let Some(serial) = erasable.iter().enumerate().find_map(|(index, serial)| {
        (!is_serial(serial) || index >= ERASABLE || erasable[..index].contains(serial))
            .then_some(serial)
    }) {
        return Err(Unwritten::Erasable(serial.clone()));
    }
    let names = named(project, machine);
    let size = (names.len()
        + format!("recipients {}\n", recipients.len()).len()
        + recipients.len() * STANZA
        + seal::NONCE
        + seal::TAG
        + 4
        + SIGNATURE)
        .saturating_add(contents.length());
    if size > LARGEST {
        return Err(Unwritten::Large { size });
    }
    let body = contents.plain();
    wrapped(names, recipients, |header| {
        let signature = Signature::made(
            writer,
            FIRST_LINE,
            &written_by(header, body.expose_secret()),
        )
        .map_err(Unwritten::Signed)?
        .to_string();
        // Its room made once, so that nothing of it is copied.
        let mut plain = atomos_secret::Buffer::with_capacity(4 + signature.len() + body.len());
        put(&mut plain, &signature);
        plain.extend_from_slice(body.expose_secret());
        Ok(plain)
    })
}

/// The bundle of the first lines `names`: a key drawn and wrapped to each
/// of `recipients`, and the contents `plain` makes of every byte before
/// them -- the writer's signature and all -- sealed under it.
fn wrapped(
    names: String,
    recipients: &[&PublicKey],
    plain: impl FnOnce(&[u8]) -> Result<atomos_secret::Buffer, Unwritten>,
) -> Result<Vec<u8>, Unwritten> {
    let mut key = Key::new(Box::new([0; KEY]));
    atomos_cryptography::random::private(key.expose_secret_mut())?;
    let info = info(names.as_bytes());
    let mut bytes = names.into_bytes();
    bytes.extend_from_slice(format!("recipients {}\n", recipients.len()).as_bytes());
    for recipient in recipients {
        bytes.extend_from_slice(&wrap(&key, recipient, &info)?);
    }
    let plain = plain(&bytes)?;
    let sealed = seal::seal(&key, plain.expose_secret(), &bytes)?;
    bytes.extend_from_slice(&sealed);
    Ok(bytes)
}

/// `key` wrapped to `recipient` under `info`: the encapsulated key, then
/// `key` sealed to it with its tag, [`STANZA`] bytes. The bundle's one
/// wrap, kept apart from everything else, as [`unwrap`] is: the pair a wrap
/// of the suite's own in atomos-cryptography replaces whole (simpler-r29-6).
fn wrap(key: &Key, recipient: &PublicKey, info: &[u8]) -> Result<Vec<u8>, Unwritten> {
    let (encapsulated, mut context) = SenderContext::new(recipient, info)?;
    let mut stanza = encapsulated.bytes().to_vec();
    stanza.extend_from_slice(&context.seal(&[], key.expose_secret())?);
    Ok(stanza)
}

/// The key the wrap `stanza` holds for `holder` under `info`, where it is
/// one of `holder`'s: none for another's, and none for one changed -- an
/// encapsulated key that is no point of the curve opens for nobody. The
/// key is copied once, from secret memory into secret memory.
fn unwrap(stanza: &[u8; STANZA], holder: &PrivateKey, info: &[u8]) -> Option<Key> {
    let (encapsulated, wrapped) = stanza.split_at(ENCAPSULATED_KEY);
    let encapsulated = EncapsulatedKey::read(encapsulated).ok()?;
    let mut context = RecipientContext::new(holder, &encapsulated, info).ok()?;
    let opened = context.open(&[], wrapped).ok()?;
    let opened = <&[u8; KEY]>::try_from(opened.expose_secret()).ok()?;
    Some(Key::init_with_mut(|key| *key = *opened))
}

/// The bundle `bytes` hold, read strictly before anything is opened.
///
/// # Errors
///
/// [`Malformed`]: more than [`LARGEST`] bytes, a first line that is not in
/// its one writing -- the format's name, a project's and a machine's name,
/// 1 to [`RECIPIENTS`] recipients -- and a bundle shorter than its
/// recipients' wraps and its sealed contents.
pub fn read(bytes: &[u8]) -> Result<Sealed, Malformed> {
    if bytes.len() > LARGEST {
        return Err(Malformed::Large { size: bytes.len() });
    }
    let mut lines = Lines { bytes, at: 0 };
    let format = "the format's name, `atomos-secret-bundle`";
    lines
        .word("")
        .filter(|first| *first == FIRST_LINE)
        .ok_or(Malformed::Line {
            line: 1,
            expected: format,
        })?;
    let mut name = |number: usize, word: &str, expected: &'static str| {
        lines
            .word(word)
            .filter(|name| is_name(name, NAME))
            .map(str::to_owned)
            .ok_or(Malformed::Line {
                line: number,
                expected,
            })
    };
    let project = name(2, "project ", "the project's name, `project <name>`")?;
    let machine = name(3, "machine ", "the machine's name, `machine <name>`")?;
    let named = lines.at;
    let expected = "how many recipients it is encrypted to, `recipients <1 to 64>`";
    let recipients = lines
        .word("recipients ")
        .and_then(|count| {
            count
                .parse::<usize>()
                .ok()
                .filter(|parsed| parsed.to_string() == count)
        })
        .filter(|count| (1..=RECIPIENTS).contains(count))
        .ok_or(Malformed::Line { line: 4, expected })?;
    let at = lines.at;
    let header = at + recipients * STANZA;
    if bytes.len() < header + seal::NONCE + seal::TAG {
        return Err(Malformed::Short {
            size: bytes.len(),
            recipients,
        });
    }
    Ok(Sealed {
        project,
        machine,
        named,
        header,
        stanzas: at,
        bytes: bytes.to_vec(),
    })
}

/// The lines a bundle begins with, read one after another.
struct Lines<'a> {
    /// The bundle.
    bytes: &'a [u8],
    /// Where the next line begins.
    at: usize,
}

impl<'a> Lines<'a> {
    /// What the next line says after `word`, where it is a line of text
    /// that begins so: the line taken only then.
    fn word(&mut self, word: &str) -> Option<&'a str> {
        let rest = &self.bytes[self.at..];
        let end = rest.iter().position(|&byte| byte == b'\n')?;
        let said = std::str::from_utf8(&rest[..end]).ok()?.strip_prefix(word)?;
        self.at += end + 1;
        Some(said)
    }
}

impl Sealed {
    /// The project it is of, as its first lines say.
    #[must_use]
    pub fn project(&self) -> &str {
        &self.project
    }

    /// The machine it installs, as its first lines say.
    #[must_use]
    pub fn machine(&self) -> &str {
        &self.machine
    }

    /// How many recipients it is encrypted to.
    #[must_use]
    pub fn recipients(&self) -> usize {
        (self.header - self.stanzas) / STANZA
    }

    /// Its contents, opened by `holder`'s key for `project`'s machine
    /// `machine`, where its writer's key is one of `trusted`: the keys of
    /// the administrator list the image carries.
    ///
    /// # Errors
    ///
    /// [`Unopened`]: another project's or another machine's bundle, one no
    /// wrap of which opens with `holder`'s key, contents changed after it
    /// was written, a writer's signature that does not hold, a writer not
    /// trusted or not admitted on the list the bundle carries, a list the
    /// register never logged, and contents that are not what a bundle
    /// carries.
    pub fn open(
        &self,
        (project, machine): (&str, &str),
        holder: &PrivateKey,
        trusted: &[administrator::PublicKey],
    ) -> Result<Contents, Unopened> {
        if self.project != project {
            return Err(Unopened::Project {
                found: self.project.clone(),
                expected: project.to_owned(),
            });
        }
        if self.machine != machine {
            return Err(Unopened::Machine {
                found: self.machine.clone(),
                expected: machine.to_owned(),
            });
        }
        let info = info(&self.bytes[..self.named]);
        // Each wrap tried: one whose encapsulated key is no point of the
        // curve, changed, opens for nobody.
        let key = self.bytes[self.stanzas..self.header]
            .as_chunks::<STANZA>()
            .0
            .iter()
            .find_map(|stanza| unwrap(stanza, holder, &info))
            .ok_or(Unopened::Recipient {
                recipients: self.recipients(),
            })?;
        let plain = seal::unseal(&key, &self.bytes[self.header..], &self.bytes[..self.header])
            .map_err(|_| Unopened::Changed)?;
        let mut contents = plain.expose_secret();
        let signature = text(&mut contents, SIGNATURE, "the writer's signature")?;
        let unsigned = |why: administrator::Error| Unopened::Unsigned {
            why: atomos_error::said(&why),
        };
        let signature = Signature::read(signature).map_err(unsigned)?;
        signature
            .verify(
                FIRST_LINE,
                &written_by(&self.bytes[..self.header], contents),
            )
            .map_err(unsigned)?;
        let writer = signature.signer();
        if !trusted.contains(writer) {
            return Err(Unopened::Untrusted {
                fingerprint: writer.fingerprint(),
            });
        }
        let contents = Contents::read(project, contents)?;
        // The image's list may be older than the bundle's: a writer
        // removed or suspended since, as the list the bundle carries says,
        // writes no bundle.
        let listed = contents.state.listed().map_err(|why| Unopened::Listed {
            why: atomos_error::said(&why),
        })?;
        match listed.administrator(writer).map(|held| held.standing) {
            Some(Standing::Admitted) => Ok(contents),
            standing => Err(Unopened::Writer {
                fingerprint: writer.fingerprint(),
                holds: standing.map_or_else(
                    || "does not name that key".to_owned(),
                    |standing| format!("holds that key {standing}"),
                ),
            }),
        }
    }
}

/// `count` as a bundle writes a length or a count: a `u32`, which every
/// count within a bundle's bounds is.
fn counted(count: usize) -> [u8; 4] {
    u32::try_from(count).unwrap_or(u32::MAX).to_be_bytes()
}

/// `text` put at the end of `plain`: its length, then its bytes.
fn put(plain: &mut atomos_secret::Buffer, text: &str) {
    plain.extend_from_slice(&counted(text.len()));
    plain.extend_from_slice(text.as_bytes());
}

/// The next text of `rest`: a `u32` length and its bytes, at most
/// `largest`.
fn text<'a>(rest: &mut &'a [u8], largest: usize, what: &'static str) -> Result<&'a str, Unread> {
    let length = usize::try_from(number(rest, what)?).unwrap_or(usize::MAX);
    if length > largest {
        return Err(Unread::Long { what, largest });
    }
    let (taken, left) = rest.split_at_checked(length).ok_or(Unread::Ends(what))?;
    *rest = left;
    std::str::from_utf8(taken).map_err(|_| Unread::Text(what))
}

/// The next `u32` of `rest`.
fn number(rest: &mut &[u8], what: &'static str) -> Result<u32, Unread> {
    let (taken, left) = rest.split_first_chunk::<4>().ok_or(Unread::Ends(what))?;
    *rest = left;
    Ok(u32::from_be_bytes(*taken))
}

/// Each text of a list at the head of `rest`: its count, then each.
fn texts<'a>(rest: &mut &'a [u8], what: &'static str) -> Result<Vec<&'a str>, Unread> {
    let count = number(rest, what)?;
    let mut texts = Vec::new();
    for _ in 0..count {
        texts.push(text(rest, atomos_statement::LONGEST, what)?);
    }
    Ok(texts)
}

impl Contents {
    /// Its contents as they are sealed: their one writing, which
    /// [`Contents::read`] reads.
    #[must_use]
    pub fn plain(&self) -> atomos_secret::Buffer {
        let state = &self.state;
        // Its room made once, so that nothing of it is copied.
        let mut plain = atomos_secret::Buffer::with_capacity(self.length());
        plain.extend_from_slice(&self.written.to_be_bytes());
        plain.extend_from_slice(self.contact.expose_secret());
        put(&mut plain, state.checkpoint());
        for acts in [state.administrators(), state.restrictions()] {
            plain.extend_from_slice(&counted(acts.len()));
            for signed in acts {
                put(&mut plain, &signed.text());
            }
        }
        plain.extend_from_slice(&counted(self.erasable.len()));
        for serial in &self.erasable {
            put(&mut plain, serial);
        }
        plain
    }

    /// How many bytes it is written as ([`Contents::plain`]).
    fn length(&self) -> usize {
        let texts = |texts: &mut dyn Iterator<Item = usize>| {
            texts.fold(4_usize, |sum, length| sum.saturating_add(4 + length))
        };
        let state = &self.state;
        [
            FIXED,
            4 + state.checkpoint().len(),
            texts(&mut state.administrators().iter().map(|act| act.text().len())),
            texts(&mut state.restrictions().iter().map(|act| act.text().len())),
            texts(&mut self.erasable.iter().map(String::len)),
        ]
        .into_iter()
        .fold(0, usize::saturating_add)
    }

    /// The contents of `project`'s bundle that `plain` is, as its seal
    /// opened them: read strictly, every part within its bound.
    ///
    /// # Errors
    ///
    /// [`Unread`]: contents that end before a part, a part that is no text,
    /// bytes after the last, a checkpoint or an act that does not read, and
    /// a state that is not `project`'s.
    pub fn read(project: &str, plain: &[u8]) -> Result<Self, Unread> {
        let (fixed, mut rest) = plain
            .split_at_checked(FIXED)
            .ok_or(Unread::Ends("the time written and the contact key"))?;
        let (written, contact) = fixed.split_at(8);
        let mut time = [0; 8];
        time.copy_from_slice(written);
        let written = u64::from_be_bytes(time);
        let mut contact_key = Key::new(Box::new([0; KEY]));
        contact_key.expose_secret_mut().copy_from_slice(contact);
        let contact = contact_key;
        let checkpoint = text(
            &mut rest,
            atomos_register::checkpoint::LARGEST,
            "the checkpoint",
        )?
        .to_owned();
        let administrators = texts(&mut rest, state::ADMINISTRATORS)?;
        let restrictions = texts(&mut rest, state::RESTRICTIONS)?;
        let what = "the disks named to be erased";
        let count = number(&mut rest, what)?;
        let mut erasable: Vec<String> = Vec::new();
        for _ in 0..count {
            let serial = text(&mut rest, SERIAL, what)?;
            if !is_serial(serial) || erasable.iter().any(|named| named == serial) {
                return Err(Unread::Serial(serial.to_owned()));
            }
            if erasable.len() == ERASABLE {
                return Err(Unread::Many {
                    what,
                    most: ERASABLE,
                });
            }
            erasable.push(serial.to_owned());
        }
        if !rest.is_empty() {
            return Err(Unread::After { bytes: rest.len() });
        }
        let acts = |texts: Vec<&str>, list: &'static str| {
            texts
                .into_iter()
                .enumerate()
                .map(|(index, text)| {
                    act::read(text.as_bytes()).map_err(|why| Unread::Act {
                        list,
                        index,
                        why: atomos_error::said(&why),
                    })
                })
                .collect::<Result<Vec<_>, _>>()
        };
        Ok(Self {
            written,
            contact,
            state: State::new(
                project,
                checkpoint,
                acts(administrators, state::ADMINISTRATORS)?,
                acts(restrictions, state::RESTRICTIONS)?,
            )?,
            erasable,
        })
    }

    /// Whether it consents to erasing the disk of `serial` that holds
    /// anything, in place of the disk's word typed out at Setup's console,
    /// at `now` (seconds since the epoch, by Setup's clock). `this` says
    /// whether the disk holds the installation of the bundle's own machine
    /// (`atomos_installer::erasure::Erased::this`).
    ///
    /// One confirmation, never a standing one: the consent is spent by the
    /// installation it allowed -- a disk that holds this machine's
    /// installation is never erased by it, so that the same medium booted
    /// again asks -- and it counts only while the bundle is a day old or
    /// less by a clock that does not read before its writing.
    #[must_use]
    pub fn consent(&self, now: u64, serial: &str, this: bool) -> Consent {
        if !self.erasable.iter().any(|named| named == serial) {
            return Consent::Unnamed;
        }
        if this {
            return Consent::Spent;
        }
        match self.age(now) {
            Age::Fresh => Consent::Given,
            age => Consent::Aged(age),
        }
    }

    /// How old the register's state it carries is at `now` (seconds since
    /// the epoch, by Setup's clock): Setup warns where it is older than a
    /// day ([`STALE`]; decision 0379 item 16).
    #[must_use]
    pub fn age(&self, now: u64) -> Age {
        Age::of(self.written, now)
    }
}

#[cfg(test)]
mod tests;
