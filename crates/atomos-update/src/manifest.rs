// SPDX-License-Identifier: Apache-2.0

//! The manifest of an update: everything the writer believes about a
//! version, and the administrator's signature over it (decision 0067).
//!
//! Text, a line each, in this order and nothing else -- then the
//! signatures, each a line naming its scheme and the signature after it, as
//! `ssh-keygen -Y sign -n atomos-update` armours one for `ed25519`:
//!
//! ```text
//! atomos-update 1
//! project office
//! machine gw
//! version 20261213T1200Z
//! requires none
//! root-hash 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
//! system 734003200 2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae
//! verity 6332416 fcde2b2edba56bf408601fb721fe9b5c338d10ee429ea04fae5511b68fbf8fb9
//! uki 41943040 baa5a0964d3320fbc0c6a922140453c8513ea24ab8fd0577034804a967248096
//! hardware-minimum boot 125829120 memory 1342177280 cores 1 disks 20000000000 ports 2 capabilities x86-64-v3,aes,tpm-2.0,uefi,secure-boot
//! hardware-recommended boot 125829120 memory 1342177280 cores 1 disks 20000000000 ports 2 capabilities x86-64-v3,aes,tpm-2.0,uefi,secure-boot
//! expires 2027-01-12
//! signature ed25519
//! -----BEGIN SSH SIGNATURE-----
//! ...
//! -----END SSH SIGNATURE-----
//! ```
//!
//! The first line says what it is signed as ([`Purpose`]): `atomos-update 1`
//! for an update, `atomos-proof 1` for a build's proof of its version, which
//! proves a version that runs and is never taken as an update.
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
//! machine has beyond what the version that runs asks; and the day it
//! expires, after which no machine takes it -- what makes an update address
//! that is frozen, or that offers an old version to some machines, show as
//! such (see [`crate::judged`]). Each signature is over the twelve lines, as
//! they are read: the reader takes only the one way of writing each, so
//! what is checked is what is believed.
//!
//! A list, each of its scheme, rather than one signature: which schemes a
//! machine requires, and of whom, is [`crate::verifier`]'s to say, and a
//! scheme added -- a second signature beside the first -- is a block more
//! here, read as the others are.

use std::fmt::Write as _;

use atomos_image::disk;
use atomos_vault::administrator::{self, Day, PrivateKey};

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

/// What a manifest is signed as, said by its first line -- and so covered
/// by its signature: the statement's domain, so that a manifest signed as
/// one is never taken as the other (decision 0078).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// An update, as `atomos publish` signs one for its month: what a
    /// machine writes ([`crate::judged`]), and what proves the version once
    /// written ([`crate::proof`]).
    Update,
    /// A build's proof of the version it built ([`crate::proof::of_a_build`]):
    /// laid beside the UKI by the build and an installation, proving the
    /// version that runs -- and never taken as an update, so that no build
    /// an administrator signs, a test's among them, is one for any machine
    /// of its name.
    Proof,
}

impl Purpose {
    /// Its first line, without its end: what the text is, and in which form.
    #[must_use]
    pub fn first_line(self) -> &'static str {
        match self {
            Self::Update => "atomos-update 1",
            Self::Proof => "atomos-proof 1",
        }
    }
}

/// How long a manifest `atomos publish` signs is taken for: thirty days
/// (decision 0067). A month is a release cadence even a small project
/// keeps, and it bounds how long a source that is frozen, or one that
/// shows some machines an older version, goes unseen: past it, a machine
/// refuses it and says so.
pub const VALID_DAYS: i64 = 30;

/// The line a signature's armour ends with.
const ARMOUR_ENDS: &str = "-----END SSH SIGNATURE-----\n";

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

    /// The name of its file at the update address, for `version`: the build's
    /// names, with the version for the machine's.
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

/// What a manifest says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// The project it is for.
    pub project: String,
    /// The machine it is for.
    pub machine: String,
    /// The version: `20261213T1200Z`.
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
    /// What it is signed as: an update, or a build's proof.
    pub purpose: Purpose,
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
            self.purpose.first_line(),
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
        Ok(format!("{statement}{}", Signature::Ed25519(signature)))
    }
}

/// One signature of a manifest, of its scheme.
#[derive(Debug, Clone)]
pub enum Signature {
    /// Ed25519, as OpenSSH signs (`SSHSIG`): `signature ed25519`.
    Ed25519(administrator::Signature),
}

impl Signature {
    /// The word its line names its scheme with.
    #[must_use]
    pub fn scheme(&self) -> &'static str {
        match self {
            Self::Ed25519(_) => "ed25519",
        }
    }

    /// The signature of `scheme` `armour` holds, read at line `line`.
    fn read(line: usize, scheme: &str, armour: &str) -> Result<Self, Error> {
        match scheme {
            "ed25519" => administrator::Signature::read(armour)
                .map(Self::Ed25519)
                .map_err(Error::Signature),
            _ => Err(Error::Scheme { line }),
        }
    }
}

impl std::fmt::Display for Signature {
    /// Its line, then its armour.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ed25519(signature) => writeln!(formatter, "signature ed25519\n{signature}"),
        }
    }
}

/// A manifest and the signatures after it, as read: not yet checked --
/// [`crate::verifier`] does, as [`crate::judged`] asks it.
#[derive(Debug, Clone)]
pub struct Signed {
    /// What it says.
    pub manifest: Manifest,
    /// The signatures over [`Manifest::statement`], in the order written.
    pub signatures: Vec<Signature>,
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
    /// A signature of a scheme no atomos signs with.
    #[error("line {line} of the manifest names a scheme of signing atomos does not know")]
    Scheme {
        /// Its number, from one.
        line: usize,
    },
}

/// What the manifest whose first line is `first` is for.
///
/// # Errors
///
/// [`Error::Line`] for a first line that names neither purpose.
fn purpose(first: Option<&str>) -> Result<Purpose, Error> {
    [Purpose::Update, Purpose::Proof]
        .into_iter()
        .find(|purpose| first == Some(purpose.first_line()))
        .ok_or_else(|| Error::Line {
            line: 1,
            expected: format!(
                "{:?} or {:?}",
                Purpose::Update.first_line(),
                Purpose::Proof.first_line()
            ),
        })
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

/// The manifest `bytes` hold, and its signatures.
///
/// # Errors
///
/// [`Error`] for anything that is not every line in its one way of being
/// written, in order, followed by one signature or more, each of a scheme
/// atomos knows.
pub fn read(bytes: &[u8]) -> Result<Signed, Error> {
    let text = std::str::from_utf8(bytes).map_err(|_| Error::Text)?;
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    // Line `number`, from one, if it is whole and `value` takes what
    // follows `key` and a space on it; refused as not `expected` otherwise.
    let line = |number: usize, key: &str, expected: &str| {
        let refused = || Error::Line {
            line: number,
            expected: expected.to_owned(),
        };
        let whole = lines
            .get(number - 1)
            .and_then(|line| line.strip_suffix('\n'))
            .ok_or_else(refused)?;
        whole
            .strip_prefix(key)
            .and_then(|rest| rest.strip_prefix(' '))
            .ok_or_else(refused)
            .map(|value| (value, refused()))
    };
    let purpose = purpose(lines.first().and_then(|line| line.strip_suffix('\n')))?;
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
    let statement: usize = lines[..number].iter().map(|line| line.len()).sum();
    let signatures = signatures(&text[statement..], number + 1)?;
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
            purpose,
        },
        signatures,
    })
}

/// The signatures `text` holds, its first line the manifest's `number`:
/// each a line `signature <scheme>`, and its armour to the line that ends
/// it.
fn signatures(mut text: &str, mut number: usize) -> Result<Vec<Signature>, Error> {
    let mut signatures = Vec::new();
    while !text.is_empty() {
        let refused = || Error::Line {
            line: number,
            expected: "a signature, `signature <scheme>` and its armour".to_owned(),
        };
        let (first, rest) = text.split_once('\n').ok_or_else(refused)?;
        let scheme = first.strip_prefix("signature ").ok_or_else(refused)?;
        let ends = rest
            .find(ARMOUR_ENDS)
            .map(|at| at + ARMOUR_ENDS.len())
            .ok_or_else(refused)?;
        let armour = &rest[..ends];
        signatures.push(Signature::read(number, scheme, armour)?);
        number += 1 + armour.lines().count();
        text = &rest[ends..];
    }
    Ok(signatures)
}

/// A part's size and SHA-256, `<bytes> <64 hexadecimal digits>`: a size
/// written without a leading nought, of at least one byte and at most
/// `largest`.
fn sized(value: &str, largest: u64) -> Option<Held> {
    let (bytes, digest) = value.split_once(' ')?;
    let counted: u64 = bytes.parse().ok()?;
    let canonical = counted.to_string() == bytes && counted > 0 && counted <= largest;
    canonical.then_some(())?;
    Some(Held {
        bytes: counted,
        sha256: sha256(digest)?,
    })
}

/// A name of the project's -- lowercase letters, digits and hyphens, a
/// letter first, no hyphen last, 63 at most.
fn named((name, refused): (&str, Error)) -> Result<String, Error> {
    well_named(name).ok_or(refused)
}

/// `name`, where it is a name of the project's -- lowercase letters, digits
/// and hyphens, a letter first, no hyphen last, 63 at most.
#[must_use]
pub fn well_named(name: &str) -> Option<String> {
    let well_formed = name
        .bytes()
        .next()
        .is_some_and(|byte| byte.is_ascii_lowercase())
        && name.len() <= 63
        && !name.ends_with('-')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
    well_formed.then(|| name.to_owned())
}

/// Whether `text` is a version as a build writes one: `20261213T1200Z`.
#[must_use]
pub fn is_version(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 14
        && bytes[..8].iter().all(u8::is_ascii_digit)
        && bytes[8] == b'T'
        && bytes[9..13].iter().all(u8::is_ascii_digit)
        && bytes[13] == b'Z'
}

/// A SHA-256 as 64 lowercase hexadecimal digits.
#[must_use]
pub fn sha256(text: &str) -> Option<[u8; 32]> {
    let lowercase = text
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    lowercase.then(|| hex::decode(text).ok()?.try_into().ok())?
}

#[cfg(test)]
mod tests {
    use atomos_vault::administrator::PrivateKey;

    use super::{Error, Held, LARGEST_UKI, Manifest, NAMESPACE, Part, Purpose, Signature, read};

    fn manifest() -> Manifest {
        Manifest {
            project: "office".to_owned(),
            machine: "gw".to_owned(),
            version: "20261213T1200Z".to_owned(),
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
            purpose: Purpose::Update,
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
                capabilities: [Capability::MicroarchitectureLevel3, Capability::Tpm2].into(),
                disks: vec![20_000_000_000],
                ports: 2,
            },
            &Level {
                capabilities: [Capability::Aes].into(),
                ..Level::default()
            },
        )
    }

    #[test]
    fn a_build_s_proof_reads_as_one_and_its_first_line_is_signed() {
        let key = PrivateKey::generate().expect("a key");
        let proof = Manifest {
            purpose: Purpose::Proof,
            ..manifest()
        };
        let written = proof.signed(&key).expect("signed");
        assert!(written.starts_with("atomos-proof 1\nproject office\n"));
        let signed = read(written.as_bytes()).expect("read");
        assert_eq!(signed.manifest, proof);
        assert_eq!(signed.text(), written);
        // Its statement is not an update's: the signature over the one is
        // none over the other.
        let [Signature::Ed25519(signature)] = signed.signatures.as_slice() else {
            panic!("one signature");
        };
        assert!(
            signature
                .verify(NAMESPACE, manifest().statement().as_bytes())
                .is_err()
        );
        let said = read(
            written
                .replacen("atomos-proof 1", "atomos-proof 2", 1)
                .as_bytes(),
        )
        .expect_err("another form")
        .to_string();
        assert!(
            said.contains(
                "line 1 of the manifest is not \"atomos-update 1\" or \"atomos-proof 1\""
            ),
            "{said}"
        );
    }

    #[test]
    fn a_signed_manifest_reads_back_as_it_was_written() {
        let key = PrivateKey::generate().expect("a key");
        let written = manifest().signed(&key).expect("signed");
        assert!(written.starts_with("atomos-update 1\nproject office\nmachine gw\n"));
        let signed = read(written.as_bytes()).expect("read");
        assert_eq!(signed.manifest, manifest());
        let [Signature::Ed25519(signature)] = signed.signatures.as_slice() else {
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

    #[test]
    fn a_barrier_s_requirement_is_signed_and_read_back() {
        let key = PrivateKey::generate().expect("a key");
        let barred = Manifest {
            requires: Some("20261201T0800Z".to_owned()),
            ..manifest()
        };
        let written = barred.signed(&key).expect("signed");
        assert!(
            written.contains("\nversion 20261213T1200Z\nrequires 20261201T0800Z\nroot-hash "),
            "{written}"
        );
        let signed = read(written.as_bytes()).expect("read");
        assert_eq!(signed.manifest, barred);
        // The requirement lifted after signing is a statement nobody signed.
        let [Signature::Ed25519(signature)] = signed.signatures.as_slice() else {
            panic!("one signature");
        };
        assert!(
            signature
                .verify(NAMESPACE, manifest().statement().as_bytes())
                .is_err()
        );
        assert!(manifest().statement().contains("\nrequires none\n"));
    }

    #[test]
    fn a_signature_of_a_scheme_atomos_does_not_know_is_refused_where_it_is() {
        let key = PrivateKey::generate().expect("a key");
        let written = manifest().signed(&key).expect("signed");
        let unknown = written.replacen("signature ed25519", "signature rsa", 1);
        let said = read(unknown.as_bytes()).expect_err("unknown");
        assert!(matches!(said, Error::Scheme { line: 13 }), "{said:?}");
        assert!(
            said.to_string().contains("line 13"),
            "{}",
            atomos_journal::said(&said)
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
            Err(Error::Line { line: 13, .. })
        ));
        // A last line with no end.
        let cut = format!("{written}signature ed25519");
        assert!(matches!(
            read(cut.as_bytes()),
            Err(Error::Line { line, .. }) if line == lines + 1
        ));
    }

    #[test]
    fn each_part_has_its_file_and_its_bound() {
        let version = "20261213T1200Z";
        let files: Vec<String> = Part::ALL.iter().map(|part| part.file(version)).collect();
        assert_eq!(
            files,
            [
                "20261213T1200Z.root.raw",
                "20261213T1200Z.root-verity.raw",
                "20261213T1200Z.efi"
            ]
        );
        assert_eq!(Part::System.largest(), atomos_image::disk::SYSTEM);
        assert_eq!(Part::Verity.largest(), atomos_image::disk::VERITY);
        assert_eq!(Part::Uki.largest(), LARGEST_UKI);
        assert_eq!(manifest().held(Part::Verity).bytes, 8192);
    }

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
            atomos_journal::said(&said)
        );
    }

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
        assert_eq!(refused("atomos-update 1", "atomos-update 2"), 1);
        assert_eq!(refused("project office", "project Office"), 2);
        assert_eq!(refused("project office", "projects office"), 2);
        assert_eq!(refused("project office", "project"), 2);
        assert_eq!(refused("project office", "project office-"), 2);
        assert_eq!(refused("project office", "project 0ffice"), 2);
        assert_eq!(refused("project office", "machine office"), 2);
        assert_eq!(refused("machine gw", "machine g_w"), 3);
        assert_eq!(
            refused("version 20261213T1200Z", "version 20261213T120Z"),
            4
        );
        assert_eq!(
            refused("version 20261213T1200Z", "version 20261213t1200Z"),
            4
        );
        assert_eq!(
            refused("version 20261213T1200Z", "version 2026121xT1200Z"),
            4
        );
        assert_eq!(
            refused("version 20261213T1200Z", "version 20261213T12x0Z"),
            4
        );
        assert_eq!(
            refused("version 20261213T1200Z", "version 20261213T1200Y"),
            4
        );
        assert_eq!(refused("requires none", "requires None"), 5);
        assert_eq!(refused("requires none", "requires 20261213T120Z"), 5);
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
        assert_eq!(refused("signature ed25519", "extra\nsignature ed25519"), 13);
        assert_eq!(refused("signature ed25519", "signatures ed25519"), 13);
        let cut = written.replacen("0303\n", "0303", 1);
        assert!(matches!(
            read(cut.as_bytes()),
            Err(Error::Line { line: 9, .. })
        ));
        // A manifest that ends before its lines do.
        let short = "atomos-update 1\nproject office\n";
        let said = read(short.as_bytes()).expect_err("short").to_string();
        assert!(said.contains("the machine's name"), "{said}");
        assert!(matches!(read(&[0xff, 0xfe]), Err(Error::Text)));
        assert!(matches!(read(b""), Err(Error::Line { line: 1, .. })));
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

    proptest::proptest! {
        #[test]
        fn any_bytes_read_as_a_manifest_or_are_refused(bytes: Vec<u8>) {
            // §7: a reader of what the network hands it panics on nothing.
            let _ = read(&bytes);
        }

        #[test]
        fn what_reads_is_what_its_statement_says(
            project in "[a-z][a-z0-9-]{0,20}[a-z0-9]",
            version in "[0-9]{8}T[0-9]{4}Z",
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

    /// The fuzz target's seeds reach their signatures: a proof's statement
    /// read whole and no signature after it, an update's up to a signature
    /// that does not read -- so that its runs start past the statement,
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
        let proof = read(&seed("proof.txt")).expect_err("no signature after it");
        assert!(
            matches!(proof, Error::Unsigned),
            "{}",
            atomos_journal::said(&proof)
        );
        let update = read(&seed("unsigned.txt")).expect_err("its signature is no signature");
        assert_eq!(update.to_string(), "the manifest's signature does not read");
    }
}
