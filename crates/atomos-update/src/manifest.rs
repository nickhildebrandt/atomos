// SPDX-License-Identifier: Apache-2.0

//! The manifest of an update: everything the writer believes about a
//! version, and the administrator's signature over it (decision 0067).
//!
//! Text, a line each, in this order and nothing else -- then the
//! signatures, each a line naming its scheme and the signature after it, as
//! `ssh-keygen -Y sign -n atomos-update` armours one for `ed25519`:
//!
//! ```text
//! atomos-update
//! project office
//! machine gw
//! version 20261213t1200z
//! requires none
//! root-hash 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
//! system 734003200 2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae
//! verity 6332416 fcde2b2edba56bf408601fb721fe9b5c338d10ee429ea04fae5511b68fbf8fb9
//! uki 41943040 baa5a0964d3320fbc0c6a922140453c8513ea24ab8fd0577034804a967248096
//! hardware-minimum boot 125829120 memory 1342177280 cores 1 disks 20000000000 nvme 0 ports 2 capabilities x86-64-v3,aes,tpm-2.0,uefi,secure-boot
//! hardware-recommended boot 125829120 memory 1342177280 cores 1 disks 20000000000 nvme 0 ports 2 capabilities x86-64-v3,aes,tpm-2.0,uefi,secure-boot
//! expires 2027-01-12
//! administrator nick 2026-12-01 2027-12-01 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA...
//! recovery ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA...
//! brake administrator_grants 3 5 6 10
//! brake administrator_removals 5 10 10 20
//! ...
//! entry database_cluster shop-db
//! entry volume search-index
//! signature ed25519
//! -----BEGIN SSH SIGNATURE-----
//! ...
//! -----END SSH SIGNATURE-----
//! ```
//!
//! The first line names the format, `atomos-update`, and carries no number:
//! a format of atomos's own names itself, and before 1.0 there is one form
//! of it (Q-535, decision 0082). It is compared exactly, as every line is
//! split on `\n` alone, so a line ended `\r\n`, or the former spelling
//! `atomos-update 1`, is refused, naming what is expected.
//!
//! The project and the machine it is for, so that a manifest signed for one
//! is no manifest for another -- an administrator's key may serve several
//! projects (Q-349); the version, the moment its build packed the system
//! (Q-325); the oldest version a machine may run and still take it straight
//! away, `requires <version>`, or `requires none` -- a barrier the
//! publisher computed, which a machine on an older version crosses by the
//! versions in between first (decision 0098); the root hash its UKI's
//! command line names, which `atomos-init`
//! finds the slot holding it by; each part's size and SHA-256, held to the
//! bytes as they are written; what the version needs of a machine's
//! hardware, at its minimum and its recommended level, each line keyed
//! `hardware-` so that none is taken for `requires`
//! ([`atomos_hardware::requirements`], decision 0099), which a machine
//! refuses it by before anything is written where it asks more than the
//! machine has beyond what the version that runs asks; the day it
//! expires, after which no machine takes it -- what makes a source of
//! versions that is frozen, or that offers an old version to some
//! machines, show as such (see [`crate::judged`]); and what the version carries that decides
//! whom its machine trusts and how it brakes ([`Declared`]): the
//! administrators, a line each as the image lists them -- [`Administrator`]'s
//! `Display` writes it, and its documentation is the line's grammar; one
//! list read by [`crate::administrators::listed`] -- whose signature the
//! machine takes once it runs the version; the recovery key's public half,
//! where the project has one, which may give any approval alone; and the velocity brake's
//! limits, a line for each class ([`atomos_brake::limits::Limits::line`]);
//! and the entries the version keeps its workloads' data in, a line each,
//! none where it keeps none ([`atomos_brake::kept`]), each one the running
//! image keeps and this one does not a deletion. The brake counts a publish
//! by what it declares against what the running image carries, before
//! anything is written, and judges it by the lower of both limits (decision
//! 0097) -- and the writer holds what it declares to the digest the UKI it
//! brings carries in its signed `.osrel` ([`crate::release`]), so that a
//! manifest that declares one thing over an image of another is refused
//! before the version starts. Each signature is over the lines, as
//! they are read: the reader takes only the one way of writing each, so
//! what is checked is what is believed.
//!
//! A list, each of its scheme, rather than one signature: which schemes a
//! machine requires, and of whom, is [`crate::verifier`]'s to say, and a
//! scheme added -- a second signature beside the first -- is a block more
//! of [`Schemed`], read as the others are.

use std::fmt::Write as _;

use atomos_brake::class::Class;
use atomos_brake::kept::{Entry, Kept};
use atomos_brake::limits::Limits;
use atomos_dns::name::{LONGEST_LABEL, is_name};
use atomos_image::disk;
use atomos_update_interface::{is_version, sha256};
use atomos_vault::administrator::{
    self, Administrator, Day, Malformed, PrivateKey, PublicKey, Schemed,
};

use crate::administrators;

/// What the `requires` line says where any version may take it.
pub const NO_REQUIREMENT: &str = "none";

/// The namespace an update's manifest is signed for: no signature made for
/// Git, an admission or anything else is one.
pub const NAMESPACE: &str = "atomos-update";

/// The most of a manifest the writer reads: its lines and a signature are
/// well under a kibibyte.
pub const LARGEST: u64 = 64 << 10;

/// The largest UKI an update brings: a kernel, a small initramfs and a
/// command line are about forty megabytes, a hundred and fifty at the
/// plausible worst (decision 0061) -- and the ESP holds three for a moment.
pub const LARGEST_UKI: u64 = 256 << 20;

/// A manifest's first line, without its end: the format's name.
pub const FIRST_LINE: &str = "atomos-update";

/// How long a manifest `atomos publish` signs is taken for: thirty days
/// (decision 0067). A month is a release cadence even a small project
/// keeps, and it bounds how long a source that is frozen, or one that
/// shows some machines an older version, goes unseen: past it, a machine
/// refuses it and says so.
pub const VALID_DAYS: i64 = 30;

/// One of the three parts of a version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    /// The system, which goes into the slot's partition of the root's type.
    System,
    /// Its verity partition: the hash tree and the parity.
    Verity,
    /// The UKI that starts it, which goes onto the ESP.
    Uki,
}

impl Part {
    /// Every part, in the order the manifest names them and the writer
    /// writes them.
    pub const ALL: [Self; 3] = [Self::System, Self::Verity, Self::Uki];

    /// The word the manifest writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Verity => "verity",
            Self::Uki => "uki",
        }
    }

    /// The name of its file, for `version`, as the writer asks for it: the
    /// build's names, with the version for the machine's.
    #[must_use]
    pub fn file(self, version: &str) -> String {
        match self {
            Self::System => format!("{version}.root.raw"),
            Self::Verity => format!("{version}.root-verity.raw"),
            Self::Uki => format!("{version}.efi"),
        }
    }

    /// The most it may be: what its partition holds on every disk, or
    /// [`LARGEST_UKI`].
    #[must_use]
    pub fn largest(self) -> u64 {
        match self {
            Self::System => disk::SYSTEM,
            Self::Verity => disk::VERITY,
            Self::Uki => LARGEST_UKI,
        }
    }
}

/// A part as the manifest holds it to its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Held {
    /// How many bytes it is.
    pub bytes: u64,
    /// Their SHA-256.
    pub sha256: [u8; 32],
}

/// What a version carries that decides whom its machine trusts and how it
/// brakes (decision 0097): what its manifest declares, and what the image
/// carries in `/etc/atomos` once it runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declared {
    /// The administrators, in the order the image lists them: one at
    /// least, no name twice.
    pub administrators: Vec<Administrator>,
    /// The public half of the project's recovery key (Q-384), where it has
    /// one.
    pub recovery: Option<PublicKey>,
    /// The velocity brake's limits.
    pub limits: Limits,
    /// The entries the version keeps its workloads' data in.
    pub entries: Kept,
}

impl Declared {
    /// It, as the brake writes and digests a declaration: what the writer
    /// holds to the digest the UKI it brings carries in its `.osrel`.
    #[must_use]
    pub fn declaration(&self) -> atomos_brake::declaration::Declaration<'_> {
        atomos_brake::declaration::Declaration {
            administrators: &self.administrators,
            recovery: self.recovery.as_ref(),
            limits: &self.limits,
            entries: &self.entries,
        }
    }

    /// The administrators alone, no recovery key, the brake's defaults:
    /// what a test that needs no more declares.
    #[must_use]
    pub fn administrators(administrators: Vec<Administrator>) -> Self {
        Self {
            administrators,
            recovery: None,
            limits: Limits::default(),
            entries: Kept::default(),
        }
    }
}

/// What a manifest says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// The project it is for.
    pub project: String,
    /// The machine it is for.
    pub machine: String,
    /// The version: `20261213t1200z`.
    pub version: String,
    /// The oldest version a machine may run and take this one straight
    /// away: none where any may. A machine running an older one takes the
    /// versions between first, each its own hop (decision 0098).
    pub requires: Option<String>,
    /// The root hash the UKI's command line names.
    pub root_hash: [u8; 32],
    /// The system.
    pub system: Held,
    /// Its verity partition.
    pub verity: Held,
    /// The UKI.
    pub uki: Held,
    /// What the version needs of a machine's hardware.
    pub requirements: atomos_hardware::requirements::Requirements,
    /// The last day it is taken on.
    pub expires: Day,
    /// What the version carries that decides whom its machine trusts and
    /// how it brakes.
    pub declared: Declared,
}

impl Manifest {
    /// What it says of `part`.
    #[must_use]
    pub fn held(&self, part: Part) -> Held {
        match part {
            Part::System => self.system,
            Part::Verity => self.verity,
            Part::Uki => self.uki,
        }
    }

    /// Its lines, as they are signed: the one way each is written.
    #[must_use]
    pub fn statement(&self) -> String {
        let mut text = format!(
            "{}\nproject {}\nmachine {}\nversion {}\nrequires {}\nroot-hash {}\n",
            FIRST_LINE,
            self.project,
            self.machine,
            self.version,
            self.requires.as_deref().unwrap_or(NO_REQUIREMENT),
            hex::encode(self.root_hash)
        );
        for part in Part::ALL {
            let held = self.held(part);
            let _ = writeln!(
                text,
                "{} {} {}",
                part.word(),
                held.bytes,
                hex::encode(held.sha256)
            );
        }
        text.push_str(&self.requirements.lines());
        let _ = writeln!(text, "expires {}", self.expires);
        text.push_str(&self.declared.declaration().lines());
        text
    }

    /// The manifest, signed with `key`: what `atomos publish` pushes.
    ///
    /// # Errors
    ///
    /// What the key could not do.
    pub fn signed(&self, key: &PrivateKey) -> Result<String, administrator::Error> {
        let statement = self.statement();
        let signature = administrator::Signature::made(key, NAMESPACE, statement.as_bytes())?;
        Ok(format!("{statement}{}", Schemed::Ed25519(signature)))
    }
}

/// A manifest and the signatures after it, as read: not yet checked --
/// [`crate::verifier`] does, as [`crate::judged`] asks it.
#[derive(Debug, Clone)]
pub struct Signed {
    /// What it says.
    pub manifest: Manifest,
    /// The signatures over [`Manifest::statement`], in the order written.
    pub signatures: Vec<Schemed>,
}

impl Signed {
    /// It written out again, its lines and its signatures in their one way
    /// of being written: what the writer keeps beside the version's UKI on
    /// the ESP, which [`read`] reads back as it was (decision 0078).
    #[must_use]
    pub fn text(&self) -> String {
        let mut text = self.manifest.statement();
        for signature in &self.signatures {
            let _ = write!(text, "{signature}");
        }
        text
    }
}

/// Why a manifest does not read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Not text.
    #[error("the manifest is not text")]
    Text,
    /// A line that is not the one expected there.
    #[error("line {line} of the manifest is not {expected}")]
    Line {
        /// Its number, from one.
        line: usize,
        /// What was expected there.
        expected: String,
    },
    /// No signature after the lines: nobody vouches for them.
    #[error(
        "the manifest carries no signature: an update is written only as an administrator \
         signed it (decision 0057)"
    )]
    Unsigned,
    /// A signature that does not read.
    #[error("the manifest's signature does not read")]
    Signature(#[source] administrator::Error),
    /// The requirements' lines, which do not read.
    #[error("line {line} of the manifest is not what the version needs of a machine's hardware")]
    Requirements {
        /// Its number, from one.
        line: usize,
        /// Why.
        #[source]
        source: atomos_hardware::requirements::Error,
    },
    /// The administrators it declares, which do not read as a list: a line
    /// refused, named by its number in the manifest.
    #[error("the administrators the version carries, as the manifest declares them")]
    Administrators(#[source] Box<administrators::Error>),
    /// A signature of a scheme no atomos signs with.
    #[error("line {line} of the manifest names a scheme of signing atomos does not know")]
    Scheme {
        /// Its number, from one.
        line: usize,
    },
}

/// What the version needs of a machine's hardware, as `lines` say it at
/// the numbers `first` and `last`, from one: each line read by its key in
/// the reader of its own, a line it refuses named by its number in the
/// manifest.
///
/// # Errors
///
/// [`Error::Requirements`].
fn hardware(
    lines: &[&str],
    [first, last]: [usize; 2],
) -> Result<atomos_hardware::requirements::Requirements, Error> {
    let text: String = lines
        .get(first - 1..last.min(lines.len()))
        .unwrap_or_default()
        .concat();
    atomos_hardware::requirements::read(&text).map_err(|source| {
        let line = match source {
            atomos_hardware::requirements::Error::Line { line, .. } => first - 1 + line,
            _ => last,
        };
        Error::Requirements { line, source }
    })
}

impl From<Malformed> for Error {
    fn from(malformed: Malformed) -> Self {
        match malformed {
            Malformed::Line { line } => Self::Line {
                line,
                expected: "a signature, `signature <scheme>` and its armour".to_owned(),
            },
            Malformed::Signature(source) => Self::Signature(source),
            Malformed::Scheme { line } => Self::Scheme { line },
        }
    }
}

/// Line `number` of `lines`, from one, where it is whole and what follows
/// `key` and a space on it -- with the refusal of it as not `expected`, for
/// a value that does not read -- or that refusal.
fn keyed<'a>(
    lines: &[&'a str],
    number: usize,
    key: &str,
    expected: &str,
) -> Result<(&'a str, Error), Error> {
    let refused = || Error::Line {
        line: number,
        expected: expected.to_owned(),
    };
    valued(lines, number, key)
        .ok_or_else(refused)
        .map(|value| (value, refused()))
}

/// What follows `key` and a space on line `number` of `lines`, from one,
/// where it is whole and so keyed.
fn valued<'a>(lines: &[&'a str], number: usize, key: &str) -> Option<&'a str> {
    lines
        .get(number - 1)?
        .strip_suffix('\n')?
        .strip_prefix(key)?
        .strip_prefix(' ')
}

/// What `lines` declare from line `first` on -- the administrators, one at
/// least, none named twice; the recovery key, where there is one; the
/// brake's limits, every class in the catalogue's order -- and the number
/// of the first line after them.
fn declared(lines: &[&str], first: usize) -> Result<(Declared, usize), Error> {
    let (administrators, mut number) = listed(lines, first)?;
    let mut recovery = None;
    let expected = "the recovery key, `recovery <key>`";
    if let Ok((written, refused)) = keyed(lines, number, "recovery", expected) {
        let key = PublicKey::read(written)
            .ok()
            .filter(|key| key.to_string() == written)
            .ok_or(refused)?;
        recovery = Some(key);
        number += 1;
    }
    let mut limits = Limits::default();
    for class in Class::ALL {
        let expected = format!(
            "the velocity brake's limits of {class}, `brake {} <an actor's per hour> <per day> \
             <the project's per hour> <per day>`",
            class.word()
        );
        let (written, refused) = keyed(lines, number, "brake", &expected)?;
        limits = limits.read_line(class, written).ok_or(refused)?;
        number += 1;
    }
    let mut entries: Vec<Entry> = Vec::new();
    let expected = "an entry the version keeps, `entry <kind> <name>`, after the one before it";
    while let Ok((written, refused)) = keyed(lines, number, "entry", expected) {
        let entry = Kept::read_line(number, written)
            .ok()
            .filter(|entry| entries.last().is_none_or(|last| last < entry))
            .ok_or(refused)?;
        entries.push(entry);
        number += 1;
    }
    Ok((
        Declared {
            administrators,
            recovery,
            limits,
            entries: Kept::of(entries),
        },
        number,
    ))
}

/// What `text` declares, written as `atomos_brake::declaration::Declaration::lines`
/// writes it -- the administrators, one at least; the recovery key, where
/// there is one; the brake's limits, every class in the catalogue's order --
/// and nothing after it: what a build records of its image
/// (`atomos_engine::manifest::declaration`), which `atomos publish`
/// declares in the manifest of that version.
///
/// # Errors
///
/// [`Error`] for a line that is not in its one way of being written, in
/// its place, or one after the declaration.
pub fn declaration(text: &str) -> Result<Declared, Error> {
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let (declared, next) = declared(&lines, 1)?;
    if next <= lines.len() {
        return Err(Error::Line {
            line: next,
            expected: "nothing after the brake's limits".to_owned(),
        });
    }
    Ok(declared)
}

/// The administrators `lines` declare from line `first` on -- every line
/// keyed `administrator`, one at least, read as one list by the one reader
/// of the administrators' lists, [`administrators::listed`] -- and the
/// number of the first line after them.
fn listed(lines: &[&str], first: usize) -> Result<(Vec<Administrator>, usize), Error> {
    let declared: Vec<(usize, &str)> = (first..)
        .map_while(|number| valued(lines, number, "administrator").map(|value| (number, value)))
        .collect();
    if declared.is_empty() {
        return Err(Error::Line {
            line: first,
            expected: "the administrators the version carries, `administrator <name> <created> \
                       <expires> <key>` a line each"
                .to_owned(),
        });
    }
    let after = first + declared.len();
    let administrators =
        administrators::listed(declared).map_err(|error| Error::Administrators(Box::new(error)))?;
    Ok((administrators, after))
}

/// The manifest `bytes` hold, and its signatures.
///
/// # Errors
///
/// [`Error`] for anything that is not every line in its one way of being
/// written, in order -- one administrator at least, none named twice --
/// followed by one signature or more, each of a scheme atomos knows.
pub fn read(bytes: &[u8]) -> Result<Signed, Error> {
    let text = std::str::from_utf8(bytes).map_err(|_| Error::Text)?;
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let line = |number: usize, key: &str, expected: &str| keyed(&lines, number, key, expected);
    if lines.first().and_then(|line| line.strip_suffix('\n')) != Some(FIRST_LINE) {
        return Err(Error::Line {
            line: 1,
            expected: format!("{FIRST_LINE:?}"),
        });
    }
    // Each line after the first in its order, its number counted rather
    // than written down, so that a line added is a line read in its place.
    let mut number = 1;
    let mut next = || {
        number += 1;
        number
    };
    let project = named(line(
        next(),
        "project",
        "the project's name, `project <name>`",
    )?)?;
    let machine = named(line(
        next(),
        "machine",
        "the machine's name, `machine <name>`",
    )?)?;
    let (version, refused) = line(next(), "version", "the version, `version <moment>`")?;
    if !is_version(version) {
        return Err(refused);
    }
    let (requires, refused) = line(
        next(),
        "requires",
        "the oldest version it is taken from, `requires <moment>` or `requires none`",
    )?;
    let requires = match requires {
        NO_REQUIREMENT => None,
        version if is_version(version) => Some(version.to_owned()),
        _ => return Err(refused),
    };
    let (root_hash, refused) = line(
        next(),
        "root-hash",
        "the root hash, `root-hash <64 hexadecimal digits>`",
    )?;
    let root_hash = sha256(root_hash).ok_or(refused)?;
    let mut held = Vec::with_capacity(Part::ALL.len());
    for part in Part::ALL {
        let expected = format!(
            "the {}'s size and SHA-256, `{} <bytes, at most {}> <64 hexadecimal digits>`",
            part.word(),
            part.word(),
            part.largest()
        );
        let (value, refused) = line(next(), part.word(), &expected)?;
        held.push(sized(value, part.largest()).ok_or(refused)?);
    }
    let requirements = hardware(
        &lines,
        atomos_hardware::requirements::Bound::ALL.map(|_| next()),
    )?;
    let (expires, refused) = line(
        next(),
        "expires",
        "the day it expires, `expires <yyyy-mm-dd>`",
    )?;
    let expires = expires
        .parse::<Day>()
        .ok()
        .filter(|day| day.to_string() == expires)
        .ok_or(refused)?;
    let (declared, after) = declared(&lines, number + 1)?;
    let statement: usize = lines[..after - 1].iter().map(|line| line.len()).sum();
    let signatures = Schemed::read(&text[statement..], after)?;
    if signatures.is_empty() {
        return Err(Error::Unsigned);
    }
    Ok(Signed {
        manifest: Manifest {
            project,
            machine,
            version: version.to_owned(),
            requires,
            root_hash,
            system: held[0],
            verity: held[1],
            uki: held[2],
            requirements,
            expires,
            declared,
        },
        signatures,
    })
}

/// A part's size and SHA-256, `<bytes> <64 hexadecimal digits>`: a size
/// written without a leading nought, of at least one byte and at most
/// `largest`.
pub(crate) fn sized(value: &str, largest: u64) -> Option<Held> {
    let (bytes, digest) = value.split_once(' ')?;
    let counted: u64 = bytes.parse().ok()?;
    let canonical = counted.to_string() == bytes && counted > 0 && counted <= largest;
    canonical.then_some(())?;
    Some(Held {
        bytes: counted,
        sha256: sha256(digest)?,
    })
}

/// `name`, where it is a name of the project's -- one DNS label by the
/// project's one name rule ([`is_name`]) -- or `refused`: a project's, a
/// machine's and an administrator's, in a manifest and in a report.
pub(crate) fn named<E>((name, refused): (&str, E)) -> Result<String, E> {
    if is_name(name, LONGEST_LABEL) {
        Ok(name.to_owned())
    } else {
        Err(refused)
    }
}

#[cfg(test)]
mod tests {
    use atomos_brake::class::Class;
    use atomos_vault::administrator::{Administrator, PrivateKey, PublicKey, Schemed};

    use super::{Declared, Error, Held, LARGEST_UKI, Manifest, NAMESPACE, Part, read};
    use crate::administrators::{self, Field};

    /// A public key of the test's, as OpenSSH writes one.
    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJJmPa8WJJ4fQ5STTIVImBqZ1dBE7k/Gdqh8Vfvwc4PW";

    /// Another.
    const OTHER_KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA+p4CUpUwmCJh1Q+xpcT1LpfXJjs7tw4zxfrzIxYMG+";

    fn administrator(name: &str, key: &str) -> Administrator {
        Administrator {
            name: name.to_owned(),
            key: PublicKey::read(key).expect("a key"),
            created: "2026-12-01".parse().expect("a day"),
            expires: "2027-12-01".parse().expect("a day"),
        }
    }

    /// Why the administrators `text`, a manifest, declares do not read as a
    /// list.
    fn list_refused(text: &str) -> administrators::Error {
        match read(text.as_bytes()) {
            Err(Error::Administrators(error)) => *error,
            other => panic!("{other:?}"),
        }
    }

    fn manifest() -> Manifest {
        Manifest {
            project: "office".to_owned(),
            machine: "gw".to_owned(),
            version: "20261213t1200z".to_owned(),
            requires: None,
            root_hash: [0xab; 32],
            system: Held {
                bytes: 4096,
                sha256: [1; 32],
            },
            verity: Held {
                bytes: 8192,
                sha256: [2; 32],
            },
            uki: Held {
                bytes: 512,
                sha256: [3; 32],
            },
            requirements: requirements(),
            expires: "2027-01-12".parse().expect("a day"),
            declared: Declared::administrators(vec![administrator("nick", KEY)]),
        }
    }

    /// What a router's version needs: a gibibyte and a quarter, two ports.
    fn requirements() -> atomos_hardware::requirements::Requirements {
        use atomos_hardware::capability::Capability;
        use atomos_hardware::requirements::{Level, Requirements};
        Requirements::new(
            &Level {
                boot: 120 << 20,
                memory: 1280 << 20,
                cores: 1,
                capabilities: [Capability::MicroarchitectureLevel, Capability::Tpm2].into(),
                disks: vec![20_000_000_000],
                nvme: 0,
                ports: 2,
            },
            &Level {
                capabilities: [Capability::Aes].into(),
                ..Level::default()
            },
        )
    }

    /// Verifies: REQ-SIGN-103. Technique: partition. Oracle: relation.
    #[test]
    fn a_signed_manifest_reads_back_as_it_was_written() {
        let key = PrivateKey::generate().expect("a key");
        let written = manifest().signed(&key).expect("signed");
        assert!(written.starts_with("atomos-update\nproject office\nmachine gw\n"));
        let signed = read(written.as_bytes()).expect("read");
        assert_eq!(signed.manifest, manifest());
        let [Schemed::Ed25519(signature)] = signed.signatures.as_slice() else {
            panic!("one signature: {:?}", signed.signatures);
        };
        assert_eq!(signed.signatures[0].scheme(), "ed25519");
        assert_eq!(signature.signer(), &key.public().expect("public"));
        // What it is over is the lines as written, for the update's
        // namespace.
        assert!(
            signature
                .verify(NAMESPACE, manifest().statement().as_bytes())
                .is_ok()
        );
        assert_eq!(
            written.split("signature ed25519\n").next(),
            Some(manifest().statement().as_str())
        );
        // Two, each read in turn: the list a second scheme is a block more
        // of.
        let twice = format!("{written}{}", &written[manifest().statement().len()..]);
        let read_twice = read(twice.as_bytes()).expect("read");
        assert_eq!(read_twice.signatures.len(), 2);
        // Written out again as read: what the writer keeps on the ESP,
        // byte for byte what was signed, each signature in its order.
        assert_eq!(signed.text(), written);
        assert_eq!(read_twice.text(), twice);
    }

    /// Verifies: REQ-UPDATE-124. Technique: partition. Oracle: specification.
    #[test]
    fn a_barrier_s_requirement_is_signed_and_read_back() {
        let key = PrivateKey::generate().expect("a key");
        let barred = Manifest {
            requires: Some("20261201t0800z".to_owned()),
            ..manifest()
        };
        let written = barred.signed(&key).expect("signed");
        assert!(
            written.contains("\nversion 20261213t1200z\nrequires 20261201t0800z\nroot-hash "),
            "{written}"
        );
        let signed = read(written.as_bytes()).expect("read");
        assert_eq!(signed.manifest, barred);
        // The requirement lifted after signing is a statement nobody signed.
        let [Schemed::Ed25519(signature)] = signed.signatures.as_slice() else {
            panic!("one signature");
        };
        assert!(
            signature
                .verify(NAMESPACE, manifest().statement().as_bytes())
                .is_err()
        );
        assert!(manifest().statement().contains("\nrequires none\n"));
    }

    /// Verifies: REQ-SIGN-91, REQ-SIGN-103. Technique: syntax. Oracle: specification.
    #[test]
    fn a_signature_of_a_scheme_atomos_does_not_know_is_refused_where_it_is() {
        let key = PrivateKey::generate().expect("a key");
        let written = manifest().signed(&key).expect("signed");
        let unknown = written.replacen("signature ed25519", "signature rsa", 1);
        let said = read(unknown.as_bytes()).expect_err("unknown");
        assert!(matches!(said, Error::Scheme { line: 28 }), "{said:?}");
        assert!(
            said.to_string().contains("line 28"),
            "{}",
            atomos_error::said(&said)
        );
        // After one that reads, at the line it begins on.
        let signature = &written[manifest().statement().len()..];
        let second = format!("{written}{}", signature.replacen("ed25519", "rsa", 1));
        let lines = written.lines().count();
        assert!(
            matches!(read(second.as_bytes()), Err(Error::Scheme { line }) if line == lines + 1)
        );
        // A signature whose armour does not end.
        let open = written.replacen("-----END SSH SIGNATURE-----\n", "", 1);
        assert!(matches!(
            read(open.as_bytes()),
            Err(Error::Line { line: 28, .. })
        ));
        // A last line with no end.
        let cut = format!("{written}signature ed25519");
        assert!(matches!(
            read(cut.as_bytes()),
            Err(Error::Line { line, .. }) if line == lines + 1
        ));
    }

    /// Verifies: REQ-UPDATE-29. Technique: exhaustive. Oracle: specification.
    #[test]
    fn each_part_has_its_file_and_its_bound() {
        let version = "20261213t1200z";
        let files: Vec<String> = Part::ALL.iter().map(|part| part.file(version)).collect();
        assert_eq!(
            files,
            [
                "20261213t1200z.root.raw",
                "20261213t1200z.root-verity.raw",
                "20261213t1200z.efi"
            ]
        );
        assert_eq!(Part::System.largest(), atomos_image::disk::SYSTEM);
        assert_eq!(Part::Verity.largest(), atomos_image::disk::VERITY);
        assert_eq!(Part::Uki.largest(), LARGEST_UKI);
        assert_eq!(manifest().held(Part::Verity).bytes, 8192);
    }

    /// Verifies: REQ-SIGN-91, REQ-SIGN-89. Technique: partition. Oracle: specification.
    #[test]
    fn a_manifest_with_no_signature_is_refused_as_unsigned() {
        let statement = manifest().statement();
        assert!(matches!(read(statement.as_bytes()), Err(Error::Unsigned)));
        let said = read(statement.as_bytes())
            .expect_err("unsigned")
            .to_string();
        assert!(said.contains("carries no signature"), "{said}");
        let armour = format!(
            "{statement}signature ed25519\n-----BEGIN SSH SIGNATURE-----\nnonsense\n\
             -----END SSH SIGNATURE-----\n"
        );
        let said = read(armour.as_bytes()).expect_err("no signature");
        assert!(
            matches!(said, Error::Signature(_)),
            "{}",
            atomos_error::said(&said)
        );
    }

    /// Verifies: REQ-SIGN-103. Technique: syntax. Oracle: specification.
    #[test]
    fn every_line_is_read_only_in_its_one_way_of_being_written() {
        let key = PrivateKey::generate().expect("a key");
        let written = manifest().signed(&key).expect("signed");
        let refused = |from: &str, to: &str| {
            let changed = written.replacen(from, to, 1);
            assert_ne!(changed, written, "{from:?} is in the manifest");
            match read(changed.as_bytes()) {
                Err(Error::Line { line, .. }) => line,
                other => panic!("{from:?} to {to:?}: {other:?}"),
            }
        };
        // The format's name alone, exactly: the former spelling with its
        // number, or the line ended `\r\n`, is refused, the name quoted.
        assert_eq!(refused("atomos-update\n", "atomos-update 1\n"), 1);
        assert_eq!(refused("atomos-update\n", "atomos-update\r\n"), 1);
        let former = written.replacen("atomos-update\n", "atomos-update 1\n", 1);
        let said = atomos_error::said(&read(former.as_bytes()).expect_err("refused"));
        assert!(said.contains("\"atomos-update\""), "{said}");
        assert_eq!(refused("project office", "project Office"), 2);
        assert_eq!(refused("project office", "projects office"), 2);
        assert_eq!(refused("project office", "project"), 2);
        assert_eq!(refused("project office", "project office-"), 2);
        assert_eq!(refused("project office", "project 0ffice"), 2);
        assert_eq!(refused("project office", "machine office"), 2);
        assert_eq!(refused("machine gw", "machine g_w"), 3);
        assert_eq!(
            refused("version 20261213t1200z", "version 20261213t120z"),
            4
        );
        assert_eq!(
            refused("version 20261213t1200z", "version 20261213t1200Z"),
            4
        );
        assert_eq!(
            refused("version 20261213t1200z", "version 2026121xt1200z"),
            4
        );
        assert_eq!(
            refused("version 20261213t1200z", "version 20261213t12x0z"),
            4
        );
        assert_eq!(
            refused("version 20261213t1200z", "version 20261213t1200y"),
            4
        );
        assert_eq!(refused("requires none", "requires None"), 5);
        assert_eq!(refused("requires none", "requires 20261213t120z"), 5);
        assert_eq!(refused("requires none", "required none"), 5);
        assert_eq!(refused("root-hash abab", "root-hash ABAB"), 6);
        assert_eq!(refused("root-hash abab", "root-hash ab"), 6);
        assert_eq!(refused("system 4096", "system 04096"), 7);
        assert_eq!(refused("system 4096", "system 0"), 7);
        assert_eq!(refused("system 4096 ", "system 4096"), 7);
        assert_eq!(refused("system 4096", "system -1"), 7);
        assert_eq!(refused("verity 8192", "verity 268435457"), 8);
        assert_eq!(refused("uki 512", "uki 268435457"), 9);
        assert_eq!(refused("uki 512", "kernel 512"), 9);
        assert_eq!(refused("0303\n", "03\n"), 9);
        assert_eq!(refused("expires 2027-01-12", "expires 2027-1-12"), 12);
        assert_eq!(refused("expires 2027-01-12", "expires 2027-02-30"), 12);
        assert_eq!(refused("expires 2027-01-12", "expires tomorrow"), 12);
        assert_eq!(refused("expires 2027-01-12", "expiry 2027-01-12"), 12);
        // A line more, or one cut short, before the signature.
        assert_eq!(refused("signature ed25519", "extra\nsignature ed25519"), 28);
        assert_eq!(refused("signature ed25519", "signatures ed25519"), 28);
        let cut = written.replacen("0303\n", "0303", 1);
        assert!(matches!(
            read(cut.as_bytes()),
            Err(Error::Line { line: 9, .. })
        ));
        // A manifest that ends before its lines do.
        let short = "atomos-update\nproject office\n";
        let said = read(short.as_bytes()).expect_err("short").to_string();
        assert!(said.contains("the machine's name"), "{said}");
        assert!(matches!(read(&[0xff, 0xfe]), Err(Error::Text)));
        assert!(matches!(read(b""), Err(Error::Line { line: 1, .. })));
    }

    /// Verifies: REQ-SIGN-104, REQ-SIGN-103. Technique: syntax. Oracle: specification.
    #[test]
    fn an_administrator_line_is_refused_by_the_one_reader_at_its_field() {
        let key = PrivateKey::generate().expect("a key");
        let written = manifest().signed(&key).expect("signed");
        // An administrator in another form than the image's, or of no name
        // of the project's: refused by the one reader of the lists, at the
        // manifest's line and the field.
        let administrator = |from: &str, to: &str| {
            let changed = written.replacen(from, to, 1);
            assert_ne!(changed, written, "{from:?} is in the manifest");
            match list_refused(&changed) {
                administrators::Error::Line { line, field, .. } => (line, field),
                other => panic!("{from:?} to {to:?}: {other:?}"),
            }
        };
        assert_eq!(
            administrator("administrator nick", "administrator  nick"),
            (13, Field::Name)
        );
        assert_eq!(
            administrator("administrator nick", "administrator Nick"),
            (13, Field::Name)
        );
        assert_eq!(
            administrator("administrator nick", "administrator nick-"),
            (13, Field::Name)
        );
        assert_eq!(
            administrator(" ssh-ed25519 AAAA", " ssh-rsa AAAA"),
            (13, Field::Key)
        );
        assert_eq!(
            administrator("2027-12-01 ssh-ed25519 AAAA", "2026-12-01 ssh-ed25519 AAAA"),
            (13, Field::Expires)
        );
        assert_eq!(
            administrator("administrator nick 2026-12-01", "administrator nick"),
            (13, Field::Expires)
        );
        // Said under the manifest's own words for the list, by its number
        // in the manifest and its field.
        let backwards = written.replacen(
            "administrator nick 2026-12-01 2027-12-01",
            "administrator nick 2026-12-01 2026-12-01",
            1,
        );
        let said = atomos_error::said(&read(backwards.as_bytes()).expect_err("refused"));
        assert!(
            said.starts_with(
                "the administrators the version carries, as the manifest declares them: line 13 \
                 is refused at its `expires`: nick's key"
            ),
            "{said}"
        );
    }

    #[test]
    fn the_hardware_lines_are_read_by_their_keys_each_in_its_one_way() {
        let key = PrivateKey::generate().expect("a key");
        let written = manifest().signed(&key).expect("signed");
        // The requirements, each line in its one way, the recommended never
        // below the minimum.
        let hardware = |from: &str, to: &str| {
            let changed = written.replacen(from, to, 1);
            assert_ne!(changed, written, "{from:?} is in the manifest");
            match read(changed.as_bytes()) {
                Err(Error::Requirements { line, .. }) => line,
                other => panic!("{from:?} to {to:?}: {other:?}"),
            }
        };
        assert_eq!(
            hardware("hardware-minimum boot", "hardware-minimum boots"),
            10
        );
        assert_eq!(
            hardware(
                "ports 2 capabilities x86-64-v3,tpm",
                "ports 02 capabilities x86-64-v3,tpm"
            ),
            10
        );
        assert_eq!(
            hardware("hardware-recommended boot", "hardware-recommended  boot"),
            11
        );
        assert_eq!(
            hardware(
                "recommended boot 125829120 memory 1342177280 cores 1",
                "recommended boot 125829120 memory 1342177280 cores 0"
            ),
            11
        );
        let said = read(
            written
                .replacen("hardware-minimum boot", "hardware-minimum boots", 1)
                .as_bytes(),
        )
        .expect_err("refused")
        .to_string();
        assert_eq!(
            said,
            "line 10 of the manifest is not what the version needs of a machine's hardware"
        );
    }

    /// Verifies: REQ-UPDATE-93, REQ-SIGN-103. Technique: syntax, partition.
    /// Oracle: specification.
    #[test]
    fn a_build_s_declaration_reads_back_as_it_was_written_and_nothing_else() {
        let declared = manifest().declared;
        let written = declared.declaration().lines();
        assert_eq!(super::declaration(&written).expect("reads"), declared);
        let refused = |text: &str| match super::declaration(text) {
            Err(Error::Line { line, .. }) => line,
            other => panic!("{text:?}: {other:?}"),
        };
        // Nothing declared, a line after the limits, or one taken out.
        assert_eq!(refused(""), 1);
        let lines = written.lines().count();
        assert_eq!(refused(&format!("{written}brake again\n")), lines + 1);
        let without_the_last = written
            .rsplit_once("brake ")
            .map(|(kept, _)| kept)
            .expect("a limit");
        assert_eq!(refused(without_the_last), lines);
    }

    /// A manifest that declares two administrators, the recovery key, a
    /// limit of its own and two kept entries, and its text signed.
    fn declaring_two() -> (Manifest, String) {
        let key = PrivateKey::generate().expect("a key");
        let two = Manifest {
            declared: Declared {
                administrators: vec![administrator("nick", KEY), administrator("anna", OTHER_KEY)],
                recovery: Some(PublicKey::read(OTHER_KEY).expect("a key")),
                limits: atomos_brake::limits::Limits::default().with(
                    Class::Deletions,
                    atomos_brake::limits::Scope::Actor,
                    atomos_brake::limits::Limit { hour: 1, day: 2 },
                ),
                entries: atomos_brake::kept::Kept::of([
                    atomos_brake::kept::Entry {
                        kind: atomos_brake::kept::Kind::Volume,
                        name: "search-index".to_owned(),
                    },
                    atomos_brake::kept::Entry {
                        kind: atomos_brake::kept::Kind::DatabaseCluster,
                        name: "shop-db".to_owned(),
                    },
                ]),
            },
            ..manifest()
        };
        let written = two.signed(&key).expect("signed");
        (two, written)
    }

    #[test]
    fn a_manifest_declares_every_administrator_the_recovery_key_and_the_limits() {
        let (two, written) = declaring_two();
        assert!(
            written.contains(&format!(
                "expires 2027-01-12\nadministrator nick 2026-12-01 2027-12-01 {KEY}\n\
                 administrator anna 2026-12-01 2027-12-01 {OTHER_KEY}\nrecovery {OTHER_KEY}\n\
                 brake administrator_grants 3 5 6 10\n"
            )),
            "{written}"
        );
        assert!(
            written.contains("\nbrake deletions 1 2 20 40\n"),
            "{written}"
        );
        assert!(
            written.contains(
                "\nbrake containment 5 10 10 20\nentry database_cluster shop-db\n\
                 entry volume search-index\nsignature ed25519\n"
            ),
            "{written}"
        );
        let signed = read(written.as_bytes()).expect("read");
        assert_eq!(signed.manifest, two);
        assert_eq!(signed.text(), written);
    }

    #[test]
    fn an_administrator_named_twice_or_a_key_twice_is_refused_at_its_second_line() {
        // Each refusal names the first by its number in the manifest.
        let (_, written) = declaring_two();
        let twice = written.replacen("administrator anna", "administrator nick", 1);
        assert!(matches!(
            list_refused(&twice),
            administrators::Error::Line {
                line: 14,
                field: Field::Name,
                refused: administrators::Refused::NamedTwice { first: 13, .. },
            }
        ));
        let shared = written.replacen(
            &format!("anna 2026-12-01 2027-12-01 {OTHER_KEY}"),
            &format!("anna 2026-12-01 2027-12-01 {KEY}"),
            1,
        );
        assert!(matches!(
            list_refused(&shared),
            administrators::Error::Line {
                line: 14,
                field: Field::Key,
                refused: administrators::Refused::KeyTwice { first: 13 },
            }
        ));
    }

    #[test]
    fn a_recovery_key_a_limit_or_an_entry_in_another_form_is_refused_at_its_line() {
        // A class left out is refused at its line too.
        let (_, written) = declaring_two();
        for (from, to, line) in [
            ("recovery ssh-ed25519", "recovery ssh-rsa", 15),
            (
                "brake administrator_grants 3 5",
                "brake administrator_grants 3 x",
                16,
            ),
            (
                "brake administrator_removals",
                "brake administrator_grants",
                17,
            ),
            ("brake containment 5 10 10 20\n", "", 29),
            // An entry out of its order, or of no kind, at its line.
            (
                "entry database_cluster shop-db\nentry volume search-index\n",
                "entry volume search-index\nentry database_cluster shop-db\n",
                31,
            ),
            ("entry volume search-index", "entry disk search-index", 31),
        ] {
            let changed = written.replacen(from, to, 1);
            assert_ne!(changed, written, "{from}");
            let error = read(changed.as_bytes()).expect_err("refused");
            assert!(
                matches!(error, Error::Line { line: at, .. } if at == line),
                "{to}: {}",
                atomos_error::said(&error)
            );
        }
    }

    #[test]
    fn a_manifest_that_declares_no_administrator_is_refused() {
        // Nobody the version would take a signature of.
        let key = PrivateKey::generate().expect("a key");
        let none = Manifest {
            declared: Declared::administrators(Vec::new()),
            ..manifest()
        }
        .signed(&key)
        .expect("signed");
        let error = read(none.as_bytes()).expect_err("no administrator");
        assert!(
            matches!(error, Error::Line { line: 13, .. }),
            "{}",
            atomos_error::said(&error)
        );
        let said = atomos_error::said(&error);
        assert!(
            said.contains("the administrators the version carries"),
            "{said}"
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-SIGN-103. Technique: property. Oracle: invariant (no panic).
        #[test]
        fn any_bytes_read_as_a_manifest_or_are_refused(bytes: Vec<u8>) {
            // §7: a reader of what the network hands it panics on nothing.
            let _ = read(&bytes);
        }

        /// A first line that is not the format's name exactly -- `\r` and
        /// a number among what it may hold -- is refused at line 1.
        #[test]
        fn a_first_line_but_the_format_s_name_is_refused(first in "[a-z0-9 \r-]{0,16}") {
            proptest::prop_assume!(first != super::FIRST_LINE);
            let key = PrivateKey::generate().expect("a key");
            let written = manifest().signed(&key).expect("signed");
            let changed = written.replacen(super::FIRST_LINE, &first, 1);
            proptest::prop_assert!(
                matches!(read(changed.as_bytes()), Err(Error::Line { line: 1, .. })),
                "{first:?}"
            );
        }

        /// Verifies: REQ-SIGN-103. Technique: property. Oracle: relation (the round trip).
        #[test]
        fn what_reads_is_what_its_statement_says(
            project in "[a-z][a-z0-9-]{0,20}[a-z0-9]",
            version in "[0-9]{8}t[0-9]{4}z",
            bytes in 1u64..=atomos_image::disk::VERITY,
        ) {
            let key = PrivateKey::generate().expect("a key");
            let mut manifest = manifest();
            manifest.project = project;
            manifest.version = version;
            manifest.verity.bytes = bytes;
            let written = manifest.signed(&key).expect("signed");
            let signed = read(written.as_bytes()).expect("read");
            proptest::prop_assert_eq!(signed.manifest, manifest);
        }
    }

    /// The fuzz target's seeds reach their signatures: a statement read
    /// whole and no signature after it, and one up to a signature that does
    /// not read -- so that its runs start past the statement,
    /// the requirements' lines among it, not at a refusal of it.
    #[test]
    fn the_fuzzers_seeds_reach_their_signatures() {
        let seed = |name: &str| {
            std::fs::read(format!(
                "{}/../../fuzz/corpus/read_update_manifest/{name}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .expect("a seed")
        };
        let statement = read(&seed("statement.txt")).expect_err("no signature after it");
        assert!(
            matches!(statement, Error::Unsigned),
            "{}",
            atomos_error::said(&statement)
        );
        let update = read(&seed("unsigned.txt")).expect_err("its signature is no signature");
        assert_eq!(update.to_string(), "the manifest's signature does not read");
    }
}
