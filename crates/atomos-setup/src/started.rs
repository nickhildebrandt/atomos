// SPDX-License-Identifier: Apache-2.0

//! What the machine started from, as `atomos-init` found it (roadmap
//! M8.29), which atomos Setup installs: the system it verified -- read
//! whole through the kernel's verity, the device-mapper's device
//! `atomos-init` named `root` (`/sys/block/dm-*/dm/name`), and its verity
//! partition made again from it, held to the root hash the kernel keeps as
//! the device's identifier (`dm/uuid`) -- the UKI on the ESP whose command
//! line names that root hash, the version systemd-boot says it started and
//! the boot loader that started it -- the version inside the signed UKI, as
//! every machine believes it (decision 0078 as amended 2026-12-23).
//!
//! **Admitted before anything is written** (roadmap M8.51): the UKI read is
//! held to the certificates the running image names as its project's, in
//! its `/usr`, which dm-verity verified ([`atomos_image::admission`]) --
//! signed by the project's key as atomos signs, never another project's,
//! unsigned or damaged -- and its version is the one its signed `.osrel`
//! says, never older than the version that runs, as its own os-release
//! says it. What is judged are the bytes Setup holds and writes: nothing
//! is read again between the judgement and the writing.
//!
//! Where on the ESP they are, and the settings that name the disks, the
//! entry systemd-boot says it started tells ([`Origin`]): an installed
//! disk's version, by its Setup entry `atomos_<version>-setup.conf`
//! (roadmap M8.32), keeps its UKI under `EFI/atomos/` and its settings
//! where an installation put them; an
//! installer medium's entry of the machine, `<machine>.conf`, keeps them in
//! the machine's directory there (`atomos_image::installer`).
//!
//! Nothing is taken from a name alone: the UKI is the one whose signed
//! command line names the root the kernel verified, and the system is what
//! the kernel read through that root; a UKI or a system that is not the
//! one that runs is refused, and nothing is written.

use std::path::{Path, PathBuf};

use atomos_image::disk::OwnedSystem;
use atomos_image::verity;
use atomos_quantity_notation::{Memory, Notation, Rounding};
use atomos_uefi_identifiers::Variable;
use atomos_uefi_variables::{Value, Variables};

/// Where the kernel lists its block devices, each device-mapper device's
/// name beside it, as `atomos-init` found the root it made.
const BLOCK: &str = "/sys/block";

/// Where the kernel says each memory node's memory (`node<N>/meminfo`),
/// under the root: sysfs's, which atomos Setup's service sees, where
/// proc(5)'s `meminfo` is hidden from it by `ProcSubset=pid`.
const NODES: &str = "/sys/devices/system/node";

/// The bytes of a sector as the kernel counts a block device's size in
/// sysfs, whatever its own.
const SECTOR: u64 = 512;

atomos_error::error! {
    /// Why what the machine started from was not found as `atomos-init` left
    /// it.
    #[derive(Debug)]
    pub(crate) enum Error {
        /// A file or variable that does not read.
        #[error("reading {path}, {what}", path = path.display())]
        Read {
            /// What was read.
            path: PathBuf,
            /// What it is.
            what: &'static str,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
        /// A variable of the firmware's that does not read.
        #[error("{what}")]
        Variable {
            /// What it is.
            what: &'static str,
            /// Why it does not read.
            #[source]
            source: atomos_uefi_variables::Error,
        },
        /// A variable of the firmware's that is not set.
        #[error("{}, {what}, is not set: nothing has been written", path.display())]
        Unset {
            /// The variable's file.
            path: PathBuf,
            /// What it is.
            what: &'static str,
        },
        /// What does not say what the machine started from as it is written.
        #[error("{0}: nothing has been written")]
        Unsaid(String),
        /// The verified root's identifier names no root hash as `atomos-init`
        /// makes it.
        #[error(
            "{path} names no root hash the system was verified against, as atomos-init makes it: \
             nothing has been written", path = path.display()
        )]
        Unrooted {
            /// Where the kernel shows the identifier.
            path: PathBuf,
            /// Why it names none.
            #[source]
            source: atomos_init::verity::identifier::Error,
        },
        /// What the running image believes or says of itself, not read.
        #[error(
            "the certificates of its project or the version the running image names could not be \
             read, and nothing has been written"
        )]
        Running(#[source] atomos_update::machine::Error),
        /// The UKI that started the machine, refused (roadmap M8.51).
        #[error(
            "atomos Setup does not install {uki}, the UKI this machine started from: {refusal}. \
             Write the medium again from the project's newest build with `atomos installer write`, \
             and start the machine from it; nothing has been written", uki = uki.display()
        )]
        Refused {
            /// Where the UKI was read.
            uki: PathBuf,
            /// What it was found to be.
            refusal: atomos_image::admission::Refusal,
        },
        /// The entry systemd-boot started names no version.
        #[error("{path}: nothing has been written", path = path.display())]
        Version {
            /// The variable.
            path: PathBuf,
            /// Why.
            #[source]
            source: atomos_init::slot::Entry,
        },
    }
}

/// Where what atomos Setup installs is kept on the ESP the machine started
/// from, as the entry systemd-boot says it started tells.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Origin {
    /// An installed disk, started in Setup's profile of a version's UKI by
    /// its Setup entry: its UKI under `EFI/atomos/`, its settings where
    /// every installation puts them.
    Installed,
    /// An installer medium, started by the entry of `machine`, the machine
    /// the image declares: its UKI and its settings in its directory there.
    Medium {
        /// The machine.
        machine: String,
    },
}

impl Origin {
    /// Where the machine whose firmware's variables are `variables`
    /// started from, the image being `machine`'s, and the entry
    /// systemd-boot says it started: a version's entry by its name, or the
    /// medium's entry of `machine` (`atomos_image::installer::entry_id`),
    /// in whichever case systemd-boot gives it.
    ///
    /// # Errors
    ///
    /// The variable not read, or an entry that is neither.
    pub(crate) fn read(variables: &Variables, machine: &str) -> Result<(Self, String), Error> {
        let variable = said(
            variables,
            &Variable::LOADER_ENTRY_SELECTED,
            "the entry systemd-boot says it started",
        )?;
        let entry = variable.text().unwrap_or_default();
        match atomos_init::slot::version(&variable) {
            Ok(_) => Ok((Self::Installed, entry)),
            Err(_) if entry.eq_ignore_ascii_case(&atomos_image::installer::entry_id(machine)) => {
                Ok((
                    Self::Medium {
                        machine: machine.to_owned(),
                    },
                    entry,
                ))
            }
            Err(source) => Err(Error::Version {
                path: variables.file(&Variable::LOADER_ENTRY_SELECTED),
                source,
            }),
        }
    }

    /// Where on the ESP at `esp` the settings are that name the disks to
    /// install onto.
    pub(crate) fn settings(&self, esp: &Path) -> PathBuf {
        esp.join(match self {
            Self::Installed => atomos_installer::install::SETTINGS_ON_THE_ESP.to_owned(),
            Self::Medium { machine } => atomos_image::installer::settings(machine),
        })
    }

    /// Where on the ESP at `esp` the UKIs are, among them the one that
    /// started the machine.
    fn images(&self, esp: &Path) -> PathBuf {
        esp.join(match self {
            Self::Installed => atomos_init::esp::BOOT_IMAGES.to_owned(),
            Self::Medium { machine } => atomos_image::installer::directory(machine),
        })
    }
}

/// What the machine started from: the UKI, the entry it was started as, and
/// the system for a disk's slot A.
#[derive(Debug)]
pub(crate) struct Started {
    uki: (PathBuf, Vec<u8>),
    entry: String,
    system: OwnedSystem,
}

impl Started {
    /// What the machine under `root` started from, as `origin` and the
    /// entry systemd-boot says it started, `entry`, place it on the ESP at
    /// `esp` ([`Origin::read`]): the system the kernel verified and the
    /// root hash it keeps as its identifier, the UKI there that names it,
    /// its version, and the boot loader systemd-boot says among the
    /// firmware's `variables`.
    ///
    /// # Errors
    ///
    /// What does not read, a UKI that names the root hash missing or not
    /// alone, a UKI the running image does not admit ([`Error::Refused`]),
    /// or a system that does not hash to the root hash.
    pub(crate) fn read(
        root: &Path,
        (esp, variables): (&Path, &Variables),
        (origin, entry): (&Origin, String),
    ) -> Result<Self, Error> {
        let (verified, bytes, hash) = verified(root)?;
        let (uki_at, uki, cmdline) = uki_naming(&origin.images(esp), &hash)?;
        let (root_hash, salt) = verity::rooted(&cmdline).ok_or_else(|| {
            Error::Unsaid(format!(
                "the UKI that names the root hash {hash} does not say how its system is held, as \
                 a build of atomos writes it"
            ))
        })?;
        let version = admitted(root, (&uki_at, &uki))?.version;
        let loader = loader(esp, variables)?;
        held_in_memory(root, (&verified, bytes))?;
        let image = whole(&verified, bytes)?;
        let verity = remade(&verified, &image, (root_hash, salt))?;
        Ok(Self {
            uki: (uki_at, uki),
            entry,
            system: OwnedSystem {
                image,
                verity,
                version,
                loader,
            },
        })
    }

    /// The UKI that started the machine, and where it was found.
    pub(crate) fn uki(&self) -> (&Path, &[u8]) {
        (&self.uki.0, &self.uki.1)
    }

    /// The entry systemd-boot says it started: a version's Setup entry,
    /// `atomos_<version>-setup.conf`, or a medium's entry of the machine,
    /// `<machine>.conf`.
    pub(crate) fn entry(&self) -> &str {
        &self.entry
    }

    /// The system, as a disk's slot A carries it.
    pub(crate) fn system(&self) -> atomos_image::disk::System<'_> {
        self.system.in_its_slot()
    }
}

/// The UKI `uki`, read at `at`, admitted to be written by the running image
/// of the machine under `root` (roadmap M8.51): signed by a key whose
/// certificate the image names as its project's, and saying a version in
/// its signed `.osrel` that is not older than the one the image says of
/// itself -- both read from the running root, as its updater reads them
/// (`atomos_update::machine::Machine`).
///
/// # Errors
///
/// [`Error::Running`] where the running image's certificates or version
/// do not read, [`Error::Refused`] for a UKI it does not admit.
fn admitted(
    root: &Path,
    (at, uki): (&Path, &[u8]),
) -> Result<atomos_image::admission::Admitted, Error> {
    let running = atomos_update::machine::Machine::under(root);
    let signers = running.signers().map_err(Error::Running)?;
    let own = running.version().map_err(Error::Running)?;
    atomos_image::admission::admitted(uki, &signers)
        .and_then(|admitted| admitted.not_older_than(&own))
        .map_err(|refusal| Error::Refused {
            uki: at.to_owned(),
            refusal,
        })
}

/// The firmware's `variable` among `variables`, `what` it is.
fn said(variables: &Variables, variable: &Variable, what: &'static str) -> Result<Value, Error> {
    variables
        .read(variable)
        .map_err(|source| Error::Variable { what, source })?
        .ok_or_else(|| Error::Unset {
            path: variables.file(variable),
            what,
        })
}

/// The file at `path`, `what` it is.
fn read(path: &Path, what: &'static str) -> Result<Vec<u8>, Error> {
    std::fs::read(path).map_err(|source| Error::Read {
        path: path.to_owned(),
        what,
        source,
    })
}

/// The UKI among the files of `images` whose command line names the root
/// hash `hash`, where it is, and that line: the one that started the
/// machine, whatever boots its name counts.
fn uki_naming(images: &Path, hash: &str) -> Result<(PathBuf, Vec<u8>, String), Error> {
    let listed = std::fs::read_dir(images).map_err(|source| Error::Read {
        path: images.to_owned(),
        what: "where the versions' UKIs are",
        source,
    })?;
    let mut names: Vec<PathBuf> = listed
        .filter_map(std::result::Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("efi"))
        })
        .collect();
    names.sort();
    let mut found = Vec::new();
    for path in names {
        let uki = read(&path, "a version's UKI")?;
        let Ok(line) = atomos_image::uki::carried(&uki, atomos_image::uki::Section::Cmdline) else {
            continue;
        };
        let line = String::from_utf8_lossy(line).into_owned();
        if named(&line, hash) {
            found.push((path, uki, line));
        }
    }
    match found.len() {
        1 => Ok(found.pop().unwrap_or_default()),
        0 => Err(Error::Unsaid(format!(
            "no UKI in {} names the root hash {hash} the machine was started with",
            images.display()
        ))),
        _ => Err(Error::Unsaid(format!(
            "{} UKIs in {} name the root hash {hash}: {}",
            found.len(),
            images.display(),
            found
                .iter()
                .map(|(path, ..)| path.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ))),
    }
}

/// Whether the command line `line` names the root hash `hash`, as PID 1
/// reads it ([`atomos_image_names::parameter`]), in whichever case it is
/// written.
fn named(line: &str, hash: &str) -> bool {
    !hash.is_empty()
        && atomos_image_names::parameter(line, atomos_image_names::ROOT_HASH)
            .is_some_and(|root| root.eq_ignore_ascii_case(hash))
}

/// The boot loader that started the machine: the file on the ESP at `esp`
/// systemd-boot says it was started as, among the firmware's `variables`.
fn loader(esp: &Path, variables: &Variables) -> Result<Vec<u8>, Error> {
    let identifier = &Variable::LOADER_IMAGE_IDENTIFIER;
    let path = said(
        variables,
        identifier,
        "the file systemd-boot says it was started as",
    )?
    .text()
    .map(|text| text.replace('\\', "/"))
    .filter(|path| {
        let relative = path.trim_start_matches('/');
        !relative.is_empty()
            && !relative
                .split('/')
                .any(|part| part.is_empty() || part == "..")
    })
    .ok_or_else(|| {
        Error::Unsaid(format!(
            "{}: no path on the ESP systemd-boot was started as",
            variables.file(identifier).display()
        ))
    })?;
    read(
        &esp.join(path.trim_start_matches('/')),
        "the boot loader that started the machine",
    )
}

/// The device under `root` the device-mapper names as `atomos-init` named
/// the root it verified ([`atomos_init::verity::NAME`]), its size in bytes,
/// and the root hash it was verified against, hexadecimal as a command line
/// names it: found by the name the kernel lists beside it, as `atomos-init`
/// found it, never by a link someone else makes; the root hash by the
/// identifier the kernel keeps for the device's life
/// ([`atomos_init::verity::identifier`]), as the updater reads it.
///
/// # Errors
///
/// No such device, the kernel's list not read, its size not said, or an
/// identifier that names no root hash.
fn verified(root: &Path) -> Result<(PathBuf, u64, String), Error> {
    let block = root.join(BLOCK.trim_start_matches('/'));
    let listed = std::fs::read_dir(&block).map_err(|source| Error::Read {
        path: block.clone(),
        what: "the kernel's block devices, among them the system it verified",
        source,
    })?;
    let device = listed
        .flatten()
        .find(|device| {
            std::fs::read_to_string(device.path().join("dm/name"))
                .is_ok_and(|name| name.trim_end() == atomos_init::verity::NAME)
        })
        .ok_or_else(|| {
            Error::Unsaid(format!(
                "no device in {} is the device-mapper's {}, the system atomos-init verified",
                block.display(),
                atomos_init::verity::NAME
            ))
        })?;
    let size = device.path().join("size");
    let sectors = read(&size, "the size of the system the kernel verified")?;
    let sectors = String::from_utf8_lossy(&sectors)
        .trim_end()
        .parse::<u64>()
        .map_err(|_| Error::Unsaid(format!("{} says no number of sectors", size.display())))?;
    let identified = device.path().join("dm/uuid");
    let shown = read(
        &identified,
        "the identifier of the system atomos-init verified",
    )?;
    let root_hash = atomos_init::verity::identifier::read(&String::from_utf8_lossy(&shown))
        .map_err(|source| Error::Unrooted {
            path: identified.clone(),
            source,
        })?;
    // Hexadecimal in small letters, as a command line names it.
    let hash = atomos_hexadecimal::encode(root_hash);
    Ok((
        root.join("dev").join(device.file_name()),
        sectors.saturating_mul(SECTOR),
        hash,
    ))
}

/// The system at `device`, `bytes` long, held to the memory the machine
/// under `root` has free -- every memory node's `MemFree`, the pages no one
/// holds -- as atomos Setup holds it there whole until it is written: until
/// the installer streams it onto the disk (roadmap M8.44). Refused in words
/// before it is read, where it does not fit. What the hold does not count:
/// the reserve the kernel keeps below `MemFree` (its watermarks, which
/// `MemAvailable` leaves out) and the verity partition made from the
/// system, under a sixtieth of it; a system that fits within that margin
/// may still not, and M8.44 ends the holding.
///
/// # Errors
///
/// The memory nodes not listed or none of them, one whose memory does not
/// read or says nothing free, or the system does not fit in what is free.
fn held_in_memory(root: &Path, (device, bytes): (&Path, u64)) -> Result<(), Error> {
    let nodes = root.join(NODES.trim_start_matches('/'));
    let listed = std::fs::read_dir(&nodes).map_err(|source| Error::Read {
        path: nodes.clone(),
        what: "the machine's memory nodes, which say the memory free",
        source,
    })?;
    let mut said: Vec<PathBuf> = listed
        .flatten()
        .filter(|entry| entry.file_name().to_str().is_some_and(node))
        .map(|entry| entry.path().join("meminfo"))
        .collect();
    said.sort();
    if said.is_empty() {
        return Err(Error::Unsaid(format!(
            "{} lists no memory node, which says the memory free",
            nodes.display()
        )));
    }
    let free = said.iter().try_fold(0u64, |sum, at| {
        let text = read(at, "what the kernel says of a memory node's memory")?;
        free(&String::from_utf8_lossy(&text))
            .map(|free| sum.saturating_add(free))
            .ok_or_else(|| Error::Unsaid(format!("{} says no MemFree", at.display())))
    })?;
    if bytes > free {
        return Err(Error::Unsaid(format!(
            "{} is the system, {bytes} bytes ({}), which atomos Setup holds in memory to install \
             it, and the machine has {free} bytes ({}) free: the system does not fit, until the \
             installer streams it onto the disk (roadmap M8.44)",
            device.display(),
            Memory(bytes).written_rounded(Rounding::Up, &Notation::ENGLISH),
            Memory(free).written_rounded(Rounding::Down, &Notation::ENGLISH)
        )));
    }
    Ok(())
}

/// Whether `name` in sysfs's list of memory nodes is a node, `node<N>`, as
/// the kernel names one beside its lists (`online`, `possible`, ...).
fn node(name: &str) -> bool {
    name.strip_prefix("node")
        .is_some_and(|number| !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()))
}

/// The memory a node's `meminfo` says is free, `Node <N> MemFree:` in
/// kibibytes as the kernel writes it, in bytes.
fn free(meminfo: &str) -> Option<u64> {
    meminfo
        .lines()
        .find_map(|line| line.split_once(" MemFree:"))?
        .1
        .trim()
        .strip_suffix(" kB")?
        .trim_end()
        .parse::<u64>()
        .ok()?
        .checked_mul(1024)
}

/// The system at `device`, `bytes` long, read whole into memory of its own
/// size: a block device's file says no length, and grown as it is read it
/// would take up to twice that.
///
/// # Errors
///
/// What does not read.
fn whole(device: &Path, bytes: u64) -> Result<Vec<u8>, Error> {
    use std::io::Read as _;
    let failed = |source| Error::Read {
        path: device.to_owned(),
        what: "the system the kernel verified",
        source,
    };
    let mut image = Vec::with_capacity(usize::try_from(bytes).unwrap_or(0));
    std::fs::File::open(device)
        .and_then(|mut file| file.read_to_end(&mut image))
        .map_err(failed)?;
    Ok(image)
}

/// The verity partition of `image` made again with the salt the UKI's line
/// names, held to its root hash: the system read through the kernel's
/// verity is the one it verified only where its tree's top is that root --
/// and then it is the build's partition byte for byte, as the writer
/// derives the superblock's UUID from that root.
fn remade(
    verified: &Path,
    image: &[u8],
    (root, salt): ([u8; 32], [u8; verity::SALT]),
) -> Result<verity::Written, Error> {
    let written = verity::write(image, salt).map_err(|error| {
        Error::Unsaid(format!(
            "{} cannot be held to its root hash: {}",
            verified.display(),
            atomos_error::said(&error)
        ))
    })?;
    if written.verity.root != root {
        return Err(Error::Unsaid(format!(
            "{} does not hash to the root hash its UKI names: it is not the system the machine \
             started",
            verified.display()
        )));
    }
    Ok(written)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::Path;

    use atomos_uefi_identifiers::Variable;
    use atomos_uefi_variables::{Attributes, Value, Variables};

    use super::{Error, Origin, Started, loader, named, remade, uki_naming};

    /// A stub of systemd's at its least, for x86-64, with room in its
    /// headers for the one section a test's UKI carries and the data
    /// directories a signature's table is named in: what
    /// `atomos_testkit::uki::stub` is, and signable.
    fn stub() -> Vec<u8> {
        let mut stub = vec![0u8; 1024];
        stub[0..2].copy_from_slice(b"MZ");
        stub[0x3C..0x40].copy_from_slice(&128u32.to_le_bytes());
        stub[128..132].copy_from_slice(b"PE\0\0");
        stub[132..134].copy_from_slice(&0x8664u16.to_le_bytes());
        stub[148..150].copy_from_slice(&240u16.to_le_bytes());
        stub[152..154].copy_from_slice(&0x20Bu16.to_le_bytes());
        stub[184..188].copy_from_slice(&4096u32.to_le_bytes());
        stub[188..192].copy_from_slice(&512u32.to_le_bytes());
        stub[212..216].copy_from_slice(&1024u32.to_le_bytes());
        // Sixteen data directories, the certificate table's among them.
        stub[260..264].copy_from_slice(&16u32.to_le_bytes());
        stub
    }

    /// The version the image of a test's machine says it is.
    const VERSION: &str = "20261223t0900z";

    /// A UKI of `stub` whose command line is `line`, as a build closes one,
    /// its `.osrel` `release`: unsigned.
    fn unsigned(line: &str, release: &str) -> Vec<u8> {
        let (mut uki, opened) = atomos_image::uki::open(
            &stub(),
            &[atomos_image::uki::Payload {
                section: atomos_image::uki::Section::OsRelease,
                data: release.as_bytes(),
            }],
            atomos_image::uki::Section::Cmdline,
            &[],
        )
        .expect("opened");
        uki.extend_from_slice(line.as_bytes());
        opened.close(uki).expect("closed")
    }

    /// The os-release of an image of `version`.
    fn release(version: &str) -> String {
        format!("ID=atomos\nIMAGE_ID=box\nIMAGE_VERSION={version}\n")
    }

    /// `uki` signed with `key`, as a build signs one.
    fn signed_with(uki: Vec<u8>, key: &atomos_testkit::secure_boot::DbKey) -> Vec<u8> {
        atomos_image::signed_data::Signatory::of(&key.certificate)
            .expect("a db certificate")
            .signed(uki, &key.key)
            .expect("signed")
    }

    /// A UKI whose command line is `line`, of [`VERSION`], signed with the
    /// project's key.
    fn uki(line: &str) -> Vec<u8> {
        signed_with(
            unsigned(line, &release(VERSION)),
            &atomos_testkit::secure_boot::PROJECT,
        )
    }

    /// A firmware variable holding `text` as systemd-boot sets one: four
    /// bytes of attributes, then UTF-16 ending in nought.
    pub(crate) fn variable(text: &str) -> Vec<u8> {
        Value::text_of(Attributes::PERSISTENT_RUNTIME, text).bytes()
    }

    #[test]
    fn a_line_names_the_root_hash_as_a_word_of_its_own_in_any_case() {
        // Requirement: the UKI installed is the one whose signed line names
        // the root the kernel verified. Technique: partition. Oracle: the
        // line a build writes (`atomos_image::verity::Verity::cmdline`).
        assert!(named("quiet roothash=ab12 ro", "ab12"));
        assert!(named("roothash=AB12", "ab12"));
        assert!(!named("roothash=ab123", "ab12"));
        assert!(!named("xroothash=ab12", "ab12"));
        assert!(!named("roothash=", ""));
        // Said twice, the hash said last is the one named, as PID 1 reads it.
        assert!(named("roothash=00ff quiet roothash=ab12", "ab12"));
        assert!(!named("roothash=ab12 quiet roothash=00ff", "ab12"));
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_line_names_a_root_hash_wherever_its_word_stands_and_by_no_other_word(
            hash in "[0-9a-f]{64}",
            before in proptest::collection::vec("[!-~]{1,12}", 0..6),
            after in proptest::collection::vec("[!-~]{1,12}", 0..6),
            upper in proptest::bool::ANY,
        ) {
            // Requirement: M8.29, the UKI Setup installs is the one whose
            // line names the root the kernel verified, wherever its word
            // stands. Technique: property over the words around it, the
            // word in either case. Oracle: the word as a build writes it
            // (`Verity::cmdline`), and the same line without it.
            let word = if upper { hash.to_ascii_uppercase() } else { hash.clone() };
            let others = |words: &[String]| {
                words
                    .iter()
                    .filter(|other| !other.starts_with("roothash="))
                    .cloned()
                    .collect::<Vec<_>>()
            };
            let (before, after) = (others(&before), others(&after));
            let line = [before.clone(), vec![format!("roothash={word}")], after.clone()]
                .concat()
                .join(" ");
            proptest::prop_assert!(named(&line, &hash), "{line}");
            let without = [before, after].concat().join(" ");
            proptest::prop_assert!(!named(&without, &hash), "{without}");
        }
    }

    #[test]
    fn the_system_s_verity_partition_is_made_again_and_held_to_its_root() {
        // Requirement: M8.29, the system installed is the one the machine
        // verified, and slot A's verity partition the build's byte for
        // byte, as `atomos install` writes it. Technique: example and its
        // mutation -- one block changed. Oracle: the build's own writer
        // (`atomos_image::verity::write`) over the same image and salt.
        let image = vec![5; 64 * atomos_image::verity::BLOCK];
        let built = atomos_image::verity::write(&image, [9; 32]).expect("whole blocks");
        let at = Path::new("/dev/dm-0");
        let again = remade(at, &image, (built.verity.root, built.verity.salt)).expect("held");
        assert_eq!(again.verity, built.verity);
        assert!(again.partition == built.partition, "another partition");
        let mut changed = image.clone();
        changed[4096] ^= 1;
        let Err(Error::Unsaid(said)) = remade(at, &changed, (built.verity.root, built.verity.salt))
        else {
            panic!("another system held");
        };
        assert!(said.contains("does not hash to the root hash"), "{said}");
    }

    #[test]
    fn the_uki_is_the_one_whose_line_names_the_root_and_none_or_two_are_refused() {
        // Requirement: nothing is taken from a name alone. Technique:
        // partition -- none, one, two that name it, and a file that is no
        // UKI. Oracle: the UKI's own `.cmdline`, read by the image crate.
        let directory = tempfile::tempdir().expect("a directory");
        let images = directory.path();
        std::fs::write(images.join("other.efi"), uki("roothash=00ff")).expect("written");
        std::fs::write(images.join("notes.txt"), b"roothash=ab12").expect("written");
        std::fs::write(images.join("broken.efi"), b"no UKI").expect("written");
        let Err(Error::Unsaid(none)) = uki_naming(images, "ab12") else {
            panic!("found");
        };
        assert!(none.starts_with("no UKI in "), "{none}");
        std::fs::write(images.join("atomos_1.efi"), uki("quiet roothash=ab12")).expect("written");
        let (at, found, line) = uki_naming(images, "ab12").expect("one");
        assert_eq!(at, images.join("atomos_1.efi"));
        assert_eq!(found, uki("quiet roothash=ab12"));
        assert_eq!(line, "quiet roothash=ab12");
        std::fs::write(images.join("ATOMOS_2.EFI"), uki("roothash=AB12")).expect("written");
        let Err(Error::Unsaid(two)) = uki_naming(images, "ab12") else {
            panic!("one of two taken");
        };
        assert!(two.starts_with("2 UKIs in "), "{two}");
    }

    #[test]
    fn the_loader_is_the_file_systemd_boot_says_it_was_started_as() {
        // Requirement: the boot loader installed is the one that started
        // the machine. Technique: partition -- a path, one that climbs out
        // of the ESP, none. Oracle: systemd-boot's `LoaderImageIdentifier`,
        // UTF-16 after four bytes of attributes, `\` between its names.
        let directory = tempfile::tempdir().expect("a directory");
        let (esp, efivars) = (directory.path().join("esp"), directory.path().join("vars"));
        std::fs::create_dir_all(esp.join("EFI/BOOT")).expect("made");
        std::fs::create_dir_all(&efivars).expect("made");
        std::fs::write(esp.join("EFI/BOOT/BOOTX64.EFI"), b"systemd-boot").expect("written");
        let set = |text: &str| {
            std::fs::write(
                efivars.join(Variable::LOADER_IMAGE_IDENTIFIER.file_name()),
                variable(text),
            )
            .expect("written");
        };
        set("\\EFI\\BOOT\\BOOTX64.EFI");
        assert_eq!(
            loader(&esp, &Variables::at(&efivars)).expect("read"),
            b"systemd-boot"
        );
        for climbing in ["\\EFI\\..\\..\\etc\\shadow", "", "\\"] {
            set(climbing);
            assert!(
                matches!(
                    loader(&esp, &Variables::at(&efivars)),
                    Err(Error::Unsaid(_))
                ),
                "{climbing:?}"
            );
        }
    }

    /// What the machine under `root`, laid out as `laid`, started from, the
    /// image the machine `box`'s: where it started from read first, as the
    /// program reads it.
    fn started(root: &Path, laid: &Laid) -> Result<Started, Error> {
        let (origin, entry) = Origin::read(&Variables::at(&laid.efivars), "box")?;
        Started::read(
            root,
            (&laid.esp, &Variables::at(&laid.efivars)),
            (&origin, entry),
        )
    }

    /// A file at `path` holding `contents`, its directories made.
    pub(crate) fn made(path: &Path, contents: &[u8]) {
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
        std::fs::write(path, contents).expect("written");
    }

    /// A machine under a root of a test's, as atomos-init and systemd-boot
    /// leave one started into Setup ([`laid`]).
    pub(crate) struct Laid {
        /// Its ESP, as atomos-init mounts it under the root.
        pub(crate) esp: std::path::PathBuf,
        /// The firmware's variables, under the root.
        pub(crate) efivars: std::path::PathBuf,
        /// The UKI that started it.
        pub(crate) uki: Vec<u8>,
        /// The system atomos-init verified.
        pub(crate) image: Vec<u8>,
        /// Its verity partition, as the build wrote it.
        pub(crate) built: atomos_image::verity::Written,
    }

    /// A machine laid out under `root` as atomos-init and systemd-boot
    /// leave one started into Setup: the device-mapper's `root`, the root
    /// hash its identifier names, beside another disk, the UKI that names
    /// it and the boot loader on the ESP, and systemd-boot's variables.
    pub(crate) fn laid(root: &Path) -> Laid {
        let esp = root.join(atomos_init::esp::RUNNING_AT.trim_start_matches('/'));
        let efivars = root.join(atomos_uefi_variables::EFIVARS.trim_start_matches('/'));
        let image = vec![5; 16 * atomos_image::verity::BLOCK];
        let built = atomos_image::verity::write(&image, [9; 32]).expect("whole blocks");
        made(
            &root.join("sys/block/dm-1/dm/uuid"),
            format!(
                "{}{}\n",
                atomos_init::verity::identifier::PREFIX,
                built.verity.root_hash()
            )
            .as_bytes(),
        );
        let started = uki(&format!("quiet {}", built.verity.cmdline()));
        made(
            &esp.join(atomos_init::esp::BOOT_IMAGES)
                .join("atomos_20261223t0900z.efi"),
            &started,
        );
        made(&esp.join("EFI/BOOT/BOOTX64.EFI"), b"systemd-boot");
        made(
            &efivars.join(Variable::LOADER_ENTRY_SELECTED.file_name()),
            &variable("atomos_20261223t0900z-setup.conf"),
        );
        made(
            &efivars.join(Variable::LOADER_IMAGE_IDENTIFIER.file_name()),
            &variable("\\EFI\\BOOT\\BOOTX64.EFI"),
        );
        made(&root.join("sys/block/sda/size"), b"64\n");
        made(&root.join("sys/block/dm-1/dm/name"), b"root\n");
        made(
            &root.join("sys/block/dm-1/size"),
            format!("{}\n", image.len() / 512).as_bytes(),
        );
        let nodes = root.join(super::NODES.trim_start_matches('/'));
        made(&nodes.join("possible"), b"0\n");
        made(
            &nodes.join("node0/meminfo"),
            b"Node 0 MemTotal:        8388608 kB\nNode 0 MemFree:         4194304 kB\n",
        );
        made(&root.join("dev/dm-1"), &image);
        // What the running image names and says of itself, in its /usr.
        made(
            &root.join(atomos_image::admission::SIGNERS.trim_start_matches('/')),
            atomos_testkit::secure_boot::PROJECT.pem().as_bytes(),
        );
        made(
            &root.join("usr/lib/os-release"),
            release(VERSION).as_bytes(),
        );
        Laid {
            esp,
            efivars,
            uki: started,
            image,
            built,
        }
    }

    #[test]
    fn a_system_larger_than_the_memory_free_is_refused_in_words_before_it_is_read() {
        // Requirement: Setup refuses in words, before it writes, an image
        // that will not fit in memory (setupinstall review, finding 3; until
        // M8.44 streams it), read where its service sees it (the QEMU test
        // found proc(5)'s meminfo hidden by `ProcSubset=pid`). Technique:
        // partition -- room enough, too little on each of two nodes and
        // enough on both, a node that says nothing free, no node listed,
        // no list, a size that is no number, the device not there to read
        // -- and the reading of a node's line and of the list's names.
        // Oracle: the kernel's `Node <N> MemFree:` in kibibytes
        // (drivers/base/node.c), its node names, and sysfs's size in
        // 512-byte sectors.
        assert_eq!(
            super::free("Node 1 MemTotal: 8 kB\nNode 1 MemFree:   4 kB\n"),
            Some(4096)
        );
        assert_eq!(super::free("Node 0 MemFree: 4 MB\n"), None);
        assert_eq!(super::free("Node 0 MemFree: many kB\n"), None);
        assert_eq!(super::free("Node 0 MemUsed: 4 kB\n"), None);
        for (name, is) in [
            ("node0", true),
            ("node12", true),
            ("node", false),
            ("nodes", false),
            ("possible", false),
        ] {
            assert_eq!(super::node(name), is, "{name}");
        }
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        let laid = laid(root);
        let said = |root: &Path| {
            started(root, &laid).map_or_else(|error| atomos_error::said(&error), |_| String::new())
        };
        assert_eq!(said(root), "", "room enough");
        // The system is 16 blocks of 4 KiB: 64 KiB, each node 32 KiB free.
        let nodes = root.join(super::NODES.trim_start_matches('/'));
        made(&nodes.join("node0/meminfo"), b"Node 0 MemFree:   32 kB\n");
        // Refused before it is read: the device not there to read either.
        let device = root.join("dev/dm-1");
        std::fs::remove_file(&device).expect("the device gone");
        assert_eq!(
            said(root),
            format!(
                "{} is the system, 65536 bytes (64\u{a0}KiB), which atomos Setup holds in memory \
                 to install it, and the machine has 32768 bytes (32\u{a0}KiB) free: the system does not \
                 fit, until the installer streams it onto the disk (roadmap M8.44): nothing has \
                 been written",
                device.display()
            )
        );
        made(&device, &laid.image);
        made(&nodes.join("node1/meminfo"), b"Node 1 MemFree:   32 kB\n");
        assert_eq!(said(root), "", "the nodes' memory together");
        made(&nodes.join("node1/meminfo"), b"Node 1 MemTotal: 8 kB\n");
        assert_eq!(
            said(root),
            format!(
                "{} says no MemFree: nothing has been written",
                nodes.join("node1/meminfo").display()
            )
        );
        std::fs::remove_dir_all(nodes.join("node0")).expect("node 0 gone");
        std::fs::remove_dir_all(nodes.join("node1")).expect("node 1 gone");
        assert_eq!(
            said(root),
            format!(
                "{} lists no memory node, which says the memory free: nothing has been written",
                nodes.display()
            )
        );
        std::fs::remove_dir_all(&nodes).expect("the list gone");
        assert!(
            said(root).starts_with(&format!(
                "reading {}, the machine's memory nodes",
                nodes.display()
            )),
            "{}",
            said(root)
        );
        made(
            &nodes.join("node0/meminfo"),
            b"Node 0 MemFree: 4194304 kB\n",
        );
        made(&root.join("sys/block/dm-1/size"), b"many\n");
        assert!(said(root).ends_with("says no number of sectors: nothing has been written"));
        made(&root.join("sys/block/dm-1/size"), b"128\n");
        std::fs::remove_file(root.join("dev/dm-1")).expect("the device gone");
        assert!(
            said(root).starts_with(&format!(
                "reading {}, the system the kernel verified",
                root.join("dev/dm-1").display()
            )),
            "{}",
            said(root)
        );
    }

    #[test]
    fn what_the_machine_started_is_read_as_atomos_init_and_systemd_boot_left_it() {
        // Requirement: M8.29, Setup installs the image the machine started
        // -- its UKI, its system and its version -- as atomos-init found it.
        // Technique: example of a whole started machine under a root of the
        // test's. Oracle: the build's own writers
        // (`atomos_image::verity::write`, `Verity::cmdline`) and
        // atomos-init's names for what it leaves.
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        let laid = laid(root);
        let read = started(root, &laid).expect("what it started");
        assert_eq!(read.uki().1, laid.uki);
        assert_eq!(
            read.uki().0,
            laid.esp
                .join(atomos_init::esp::BOOT_IMAGES)
                .join("atomos_20261223t0900z.efi")
        );
        assert_eq!(read.entry(), "atomos_20261223t0900z-setup.conf");
        let system = read.system();
        assert_eq!(system.image, laid.image);
        assert!(
            system.verity == laid.built.partition,
            "the build's partition"
        );
        assert_eq!(system.held, laid.built.verity);
        assert_eq!(system.version, "20261223t0900z");
        assert_eq!(system.loader, b"systemd-boot");
    }

    #[test]
    fn what_the_machine_started_not_as_atomos_init_left_it_is_refused_saying_what() {
        // Requirement: M8.29, nothing is taken from a name alone, and what
        // does not read installs nothing (section 7). Technique: partition
        // -- each thing read missing or not as it is written, one at a
        // time, on a machine laid out whole. Oracle: what each step reads,
        // in the order it reads it.
        let refused = |broken: &dyn Fn(&Path, &Laid)| {
            let directory = tempfile::tempdir().expect("a directory");
            let root = directory.path();
            let laid = laid(root);
            broken(root, &laid);
            atomos_error::said(&started(root, &laid).expect_err("refused"))
        };
        let images = refused(&|_, laid| {
            std::fs::remove_dir_all(laid.esp.join(atomos_init::esp::BOOT_IMAGES)).expect("gone");
        });
        assert!(images.contains("where the versions' UKIs are"), "{images}");
        let unheld = refused(&|_, laid| {
            let line = format!("roothash={}", laid.built.verity.root_hash());
            made(
                &laid
                    .esp
                    .join(atomos_init::esp::BOOT_IMAGES)
                    .join("atomos_20261223t0900z.efi"),
                &uki(&line),
            );
        });
        assert!(
            unheld.contains("does not say how its system is held"),
            "{unheld}"
        );
        let unnamed = refused(&|_, laid| {
            made(
                &laid
                    .efivars
                    .join(Variable::LOADER_ENTRY_SELECTED.file_name()),
                &variable("auto-windows"),
            );
        });
        assert!(
            unnamed.contains(&Variable::LOADER_ENTRY_SELECTED.file_name()),
            "{unnamed}"
        );
        let block = refused(&|root, _| {
            std::fs::remove_dir_all(root.join("sys/block")).expect("gone");
        });
        assert!(block.contains("the kernel's block devices"), "{block}");
        let other = refused(&|root, _| made(&root.join("sys/block/dm-1/dm/name"), b"other\n"));
        assert!(other.contains("is the device-mapper's root"), "{other}");
        let unidentified = refused(&|root, _| {
            std::fs::remove_file(root.join("sys/block/dm-1/dm/uuid")).expect("gone");
        });
        assert!(
            unidentified.contains("the identifier of the system atomos-init verified"),
            "{unidentified}"
        );
        let foreign = refused(&|root, _| {
            made(&root.join("sys/block/dm-1/dm/uuid"), b"CRYPT-LUKS2-0\n");
        });
        assert!(
            foreign.contains("names no root hash the system was verified against"),
            "{foreign}"
        );
        let cut = refused(&|root, laid| {
            made(&root.join("dev/dm-1"), &laid.image[..laid.image.len() - 1]);
        });
        assert!(cut.contains("cannot be held to its root hash"), "{cut}");
    }

    #[test]
    fn the_uki_is_admitted_by_the_running_image_s_project_and_version_before_anything_is_written() {
        // Requirement: roadmap M8.51 -- Setup writes no UKI another
        // project's key signed, none unsigned or damaged, none that says no
        // version or one older than its own, each refusal said in words
        // with what to do; and a version signed by the project's next key
        // where the running image names both. Technique: partition over
        // the signer, the damage and the version, each refusal with its
        // breaker (the running image naming the other key admits what it
        // refused). Oracle: the certificates and the os-release the running
        // root carries, and Authenticode as the build signs.
        use atomos_testkit::secure_boot::{ANOTHER, NEXT, PROJECT};
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        let laid = laid(root);
        let line = format!("quiet {}", laid.built.verity.cmdline());
        let at = laid
            .esp
            .join(atomos_init::esp::BOOT_IMAGES)
            .join("atomos_20261223t0900z.efi");
        let signers = root.join(atomos_image::admission::SIGNERS.trim_start_matches('/'));
        let tried = |uki: &[u8]| {
            made(&at, uki);
            started(root, &laid).map(|read| read.system().version.to_owned())
        };
        let refused = |uki: &[u8]| atomos_error::said(&tried(uki).expect_err("refused"));
        let prefix = format!(
            "atomos Setup does not install {}, the UKI this machine started from: ",
            at.display()
        );
        let remedy = ". Write the medium again from the project's newest build with `atomos \
                      installer write`, and start the machine from it; nothing has been written";
        // Another project's key.
        let foreign = signed_with(unsigned(&line, &release(VERSION)), &ANOTHER);
        let said = refused(&foreign);
        assert!(
            said.starts_with(&format!(
                "{prefix}the image is signed by another project's key, not by this project's ("
            )) && said.ends_with(remedy),
            "{said}"
        );
        // Breaker: the running image naming that key admits it.
        made(&signers, ANOTHER.pem().as_bytes());
        assert_eq!(tried(&foreign).expect("admitted"), VERSION);
        made(&signers, PROJECT.pem().as_bytes());
        // Unsigned.
        assert_eq!(
            refused(&unsigned(&line, &release(VERSION))),
            format!(
                "{prefix}the image is not signed: a machine of this project starts no image its \
                 project did not sign, and it is not written{remedy}"
            )
        );
        // Damaged: a byte of its command line changed after it was signed.
        let mut damaged = uki(&line);
        let word = damaged
            .windows(5)
            .position(|window| window == b"quiet")
            .expect("its line");
        damaged[word] = b'Q';
        let said = refused(&damaged);
        assert!(
            said.starts_with(&format!(
                "{prefix}the image is damaged -- its signature names the \
                                       certificate "
            )) && said.contains("the image was changed after it was signed"),
            "{said}"
        );
        // Older than the version that runs, and saying none.
        let older = signed_with(unsigned(&line, &release("20261101t0000z")), &PROJECT);
        assert_eq!(
            refused(&older),
            format!(
                "{prefix}the image is version 20261101t0000z, older than {VERSION}, the version \
                 this system runs: nothing older than what runs is written{remedy}"
            )
        );
        // Breaker: the running image older still.
        made(
            &root.join("usr/lib/os-release"),
            release("20261001t0000z").as_bytes(),
        );
        assert_eq!(tried(&older).expect("admitted"), "20261101t0000z");
        made(
            &root.join("usr/lib/os-release"),
            release(VERSION).as_bytes(),
        );
        let none = signed_with(unsigned(&line, "ID=atomos\n"), &PROJECT);
        assert!(
            refused(&none).contains("the image says no version in its signed os-release"),
            "{}",
            refused(&none)
        );
        // The project's next key, where the running image names both.
        let next = signed_with(unsigned(&line, &release(VERSION)), &NEXT);
        assert!(refused(&next).contains("signed by another project's key"));
        made(
            &signers,
            format!("{}{}", PROJECT.pem(), NEXT.pem()).as_bytes(),
        );
        assert_eq!(tried(&next).expect("admitted"), VERSION);
        assert_eq!(tried(&uki(&line)).expect("admitted"), VERSION);
        // What the running image says of itself, not read: refused too.
        std::fs::remove_file(&signers).expect("gone");
        let said = refused(&uki(&line));
        assert!(
            said.starts_with(
                "the certificates of its project or the version the running image names could \
                 not be read, and nothing has been written: reading "
            ),
            "{said}"
        );
        made(&signers, PROJECT.pem().as_bytes());
        std::fs::remove_file(root.join("usr/lib/os-release")).expect("gone");
        assert!(refused(&uki(&line)).contains("usr/lib/os-release"));
    }

    #[test]
    fn on_a_medium_what_started_is_read_from_the_directory_of_the_machine_whose_entry_it_was() {
        // Requirement: decision 0133 as amended 2026-12-26 and M8.29 -- Setup
        // started from the project's medium by a machine's entry installs
        // that machine: its UKI and its settings, from the machine's
        // directory on the medium's ESP.
        // Technique: partition by the entry systemd-boot started -- a
        // version's, the medium's entry of the machine in either case,
        // another machine's, nobody's -- then the medium read whole, and its
        // UKI named as no version's. Oracle: the places the medium is
        // written in (`atomos_image::installer`), an installed disk's
        // (`atomos_image::disk`, `SETTINGS_ON_THE_ESP`), and systemd-boot's
        // entry identifiers.
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        let laid = laid(root);
        let selected = laid
            .efivars
            .join(Variable::LOADER_ENTRY_SELECTED.file_name());
        let origin = |entry: &str| {
            made(&selected, &variable(entry));
            Origin::read(&Variables::at(&laid.efivars), "box")
        };
        let version = "20261223t0900z";
        assert_eq!(
            origin("atomos_20261223t0900z-setup.conf").expect("a version's"),
            (
                Origin::Installed,
                "atomos_20261223t0900z-setup.conf".to_owned()
            )
        );
        for entry in ["box.conf", "BOX.CONF"] {
            assert_eq!(
                origin(entry).expect("the medium's"),
                (
                    Origin::Medium {
                        machine: "box".to_owned()
                    },
                    entry.to_owned()
                )
            );
        }
        for entry in ["desk.conf", "auto-windows"] {
            let said = atomos_error::said(&origin(entry).expect_err("nobody's"));
            assert!(
                said.contains(&Variable::LOADER_ENTRY_SELECTED.file_name()),
                "{said}"
            );
        }
        std::fs::remove_file(&selected).expect("gone");
        let said = atomos_error::said(
            &Origin::read(&Variables::at(&laid.efivars), "box").expect_err("unread"),
        );
        assert!(
            said.contains("the entry systemd-boot says it started"),
            "{said}"
        );
        // Where each keeps what Setup installs.
        let esp = &laid.esp;
        let medium = Origin::Medium {
            machine: "box".to_owned(),
        };
        assert_eq!(
            medium.settings(esp),
            esp.join("EFI/atomos/box/settings.yml")
        );
        assert_eq!(
            Origin::Installed.settings(esp),
            esp.join(atomos_installer::install::SETTINGS_ON_THE_ESP)
        );
        // The medium read whole: the UKI in the machine's directory, the
        // version its signed os-release's.
        // The installed version's UKI taken away by its name: the directory
        // holds the machine's ID beside it.
        std::fs::remove_file(
            esp.join(atomos_init::esp::BOOT_IMAGES)
                .join("atomos_20261223t0900z.efi"),
        )
        .expect("gone");
        let uki_at = esp.join(atomos_image::installer::boot_image("box", version));
        made(&uki_at, &laid.uki);
        made(
            &esp.join(atomos_image::installer::settings("box")),
            b"hostname: box\n",
        );
        made(&selected, &variable("box.conf"));
        let read = started(root, &laid).expect("what the medium started");
        assert_eq!(read.uki(), (uki_at.as_path(), laid.uki.as_slice()));
        assert_eq!(read.entry(), "box.conf");
        assert_eq!(read.system().version, version);
        // Its UKI under another version's name, or none: its version is
        // still the one it says in its signed os-release, never a name's.
        for name in ["atomos_20991231t2359z.efi", "box.efi"] {
            let renamed = esp
                .join(atomos_image::installer::directory("box"))
                .join(name);
            std::fs::remove_file(&uki_at).ok();
            std::fs::remove_file(&renamed).ok();
            made(&renamed, &laid.uki);
            let read = started(root, &laid).expect("what the medium started");
            assert_eq!(read.system().version, version, "{name}");
            std::fs::remove_file(&renamed).expect("removed");
        }
    }
}
