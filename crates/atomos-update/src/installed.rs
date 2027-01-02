// SPDX-License-Identifier: Apache-2.0

//! An installed machine that does not run, read from its disk (Q-471):
//! what the writer needs of a machine where atomos Setup, started from the
//! machine's installer stick, brings it the version the stick carries
//! ([`crate::stick`]) -- the same writer, the same steps, the machine read
//! from where it lies instead of from what runs.
//!
//! | The running machine has | The installed machine is read |
//! | --- | --- |
//! | the slot the verified root reads, by the kernel | the slot whose verity partition's top block the root hash of the UKI its ESP marks good is the digest of ([`good`]) |
//! | the root hash in the verified root's identifier | the root hash on that UKI's signed command line, the UKI admitted by the project's certificates the system reading it was started under Secure Boot by |
//! | its image's files under `/`, verified by dm-verity | the image in that slot made a verified device of its own by the one way atomos makes one (`atomos_init::verity::device`) and mounted read-only (`crate::stick::Opened`) |
//! | its ESP at `/efi` | its ESP mounted where Setup lays it out (`crate::stick::Opened`) |
//! | the slots' partitions by udev's links | the partitions its table numbers as two slots ([`laid`]) |
//! | the minimum the floor's unit read of the TPM into `/run` | the same counter read from the TPM, by the same reader ([`crate::kept::read`]) |
//! | the brake's ledger anchor the clock unit read and raised | the same, by the same function ([`crate::kept::Kept::anchor_kept`]) |
//! | the hardware the hardware unit recorded | the hardware read now, where the machine is ([`atomos_hardware::inventory::Inventory::of`]) |
//!
//! Nothing it reads is believed past what holds it: the UKI marked good
//! is admitted before its command line is read, the slot is the one its
//! root hash verifies, and the image's files are read through dm-verity.

use std::path::{Path, PathBuf};

use atomos_image::gpt::{self, Kind};
use atomos_init::verity::Root;

use crate::esp::Esp;
use crate::machine::{SlotName, Tabled, Untabled};

/// The device-mapper's name of the image an installed machine is read
/// by: never the verified root's own ([`atomos_init::verity::NAME`]),
/// which the system reading it runs from.
pub const MAPPED: &str = "atomos-installed";

/// Where `crate::stick::Opened` mounts the image in the slot marked good, under the
/// directory it is given.
pub const ROOT: &str = "root";

/// Where `crate::stick::Opened` mounts the ESP, under the directory it is given.
pub const ESP: &str = "esp";

/// An installed machine that does not run, as read from its disk: what
/// [`crate::machine::Machine::installed`] answers the writer with.
#[derive(Debug, Clone)]
pub struct Installed {
    /// Where the image in the slot marked good is mounted, read-only,
    /// through dm-verity: its files, as a running machine's root holds
    /// them.
    pub root: PathBuf,
    /// Where its ESP is mounted.
    pub esp: PathBuf,
    /// The firmware's variables: the machine's own, as the system reading
    /// it shows them.
    pub efivars: PathBuf,
    /// Each slot's system partition and verity partition, A then B.
    pub slots: [[PathBuf; 2]; 2],
    /// The slot marked good: the one the machine starts, and falls back to.
    pub good: SlotName,
    /// The root hash of the system in it.
    pub root_hash: [u8; 32],
    /// The minimum version its TPM holds, or why it was not read.
    pub floor: Result<atomos_image::floor::Floor, String>,
    /// The velocity brake's ledger anchor in its TPM, kept as its ledger
    /// asks, or why not.
    pub anchor: Result<atomos_ledger::anchor::Reading, String>,
    /// Its hardware, or why it was not read.
    pub hardware: Result<atomos_hardware::inventory::Inventory, String>,
    /// The boot's identifier and the TPM's clock, or why not.
    pub sensed: Result<atomos_brake::clock::Sensed, String>,
}

atomos_error::error! {
    /// Why an installed machine was not read.
    #[derive(Debug)]
    pub enum Error {
        /// Something of the disk did not read.
        #[error("reading {}", path.display())]
        Read {
            /// What.
            path: PathBuf,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
        /// The disk's table is none atomos reads.
        #[error("the table of {}", disk.display())]
        Table {
            /// The disk.
            disk: PathBuf,
            /// What is wrong with it.
            #[source]
            source: gpt::Malformed,
        },
        /// The disk is no installation of atomos's: no ESP and two slots.
        #[error("{} holds no atomos installation: {why}", disk.display())]
        Uninstalled {
            /// The disk.
            disk: PathBuf,
            /// What it holds instead.
            why: String,
        },
        /// The ESP does not read.
        #[error(transparent)]
        Esp(#[from] crate::esp::Error),
        /// No version on the ESP is marked good.
        #[error(
            "no version on {} is marked good: the machine never completed a start of any version \
             it holds, and no version is written beside none",
            esp.display()
        )]
        Unmarked {
            /// The ESP.
            esp: PathBuf,
        },
        /// The UKI marked good is none the project's certificates admit.
        #[error("{}, the UKI marked good: {refusal}", uki.display())]
        Unadmitted {
            /// Where it is.
            uki: PathBuf,
            /// What it was found to be.
            refusal: atomos_image::admission::Refusal,
        },
        /// The UKI marked good names no system as a build of atomos does, or
        /// says another version than its name.
        #[error("{}, the UKI marked good, {why}", uki.display())]
        Unrooted {
            /// Where it is.
            uki: PathBuf,
            /// What it says instead.
            why: String,
        },
        /// No slot, or both, holds the system marked good.
        #[error(
            "{} slot{} of {} hold{} the system {version} marked good names, root hash {}: the \
             machine is not read",
            if *held == 0 { "no" } else { "both" },
            if *held == 0 { "" } else { "s" },
            disk.display(),
            if *held == 0 { "s" } else { "" },
            atomos_hexadecimal::encode(root_hash)
        )]
        Slot {
            /// The disk.
            disk: PathBuf,
            /// The version marked good.
            version: String,
            /// Its root hash.
            root_hash: [u8; 32],
            /// How many slots hold it.
            held: usize,
        },
    }
}

/// An installed machine's disk as its table lays it out: its ESP, and its
/// two slots' system and verity partitions, by the devices the kernel
/// names its partitions with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Laid {
    /// The disk.
    pub disk: PathBuf,
    /// Its ESP.
    pub esp: PathBuf,
    /// Each slot's system partition and verity partition, A then B.
    pub slots: [[PathBuf; 2]; 2],
}

/// The disk the kernel names `disk`, under `root` -- `/`, or a test's
/// directory -- read as its table lays it out ([`Laid`]): its table read in
/// its own sectors, as the kernel says them, its ESP the one EFI System
/// partition, its slots the two [`atomos_image::disk::slots`] finds, each partition the
/// device of the kernel's whose number is the entry's.
///
/// # Errors
///
/// [`Error::Read`], [`Error::Table`], and [`Error::Uninstalled`] for a
/// table of no ESP or two slots, or a partition the kernel does not show.
pub fn laid(root: &Path, disk: &str) -> Result<Laid, Error> {
    let block = root.join(crate::machine::BLOCK).join(disk);
    let uninstalled = |why: String| Error::Uninstalled {
        disk: root.join("dev").join(disk),
        why,
    };
    let Tabled {
        device,
        table,
        slots,
    } = crate::machine::tabled(root, disk).map_err(|untabled| match untabled {
        Untabled::Sectors(why) => uninstalled(why),
        Untabled::Read { path, source } => Error::Read { path, source },
        Untabled::Table { disk, source } => Error::Table { disk, source },
    })?;
    let node = |number: u32| {
        partition(&block, number)
            .map(|name| root.join("dev").join(name))
            .ok_or_else(|| uninstalled(format!("the kernel shows no partition {number} of it")))
    };
    let esps: Vec<u32> = table
        .held()
        .iter()
        .filter(|held| held.kind == Kind::EfiSystem.guid())
        .map(|held| held.number)
        .collect();
    let [esp] = esps.as_slice() else {
        return Err(uninstalled(format!("{} EFI System partitions", esps.len())));
    };
    let slots = slots.ok_or_else(|| uninstalled("no two slots in its table".to_owned()))?;
    let [a, b] = &slots;
    Ok(Laid {
        esp: node(*esp)?,
        slots: [
            [node(a.system.number)?, node(a.verity.number)?],
            [node(b.system.number)?, node(b.verity.number)?],
        ],
        disk: device,
    })
}

/// The name of the partition numbered `number` of the disk whose sysfs
/// directory is `block`: its child whose `partition` says the number --
/// `vda1`, `nvme0n1p1`, `mmcblk0p1` -- whatever the naming.
fn partition(block: &Path, number: u32) -> Option<std::ffi::OsString> {
    std::fs::read_dir(block).ok()?.flatten().find_map(|child| {
        std::fs::read_to_string(child.path().join("partition"))
            .is_ok_and(|said| said.trim() == number.to_string())
            .then(|| child.file_name())
    })
}

/// The version an installed machine's ESP marks good, and the system it
/// starts: the newest UKI under a name that counts no boots -- as
/// `atomos-init` and systemd-boot leave a version that completed a start,
/// and as the version installed is laid -- admitted, its system, and the
/// slot holding it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Good {
    /// The version.
    pub version: String,
    /// The system its signed command line names.
    pub root: Root,
    /// Its root hash.
    pub root_hash: [u8; 32],
    /// The slot holding it.
    pub slot: SlotName,
}

/// The version the ESP mounted at `esp` marks good ([`Good`]), its UKI
/// admitted by `signers` -- the project's certificates the system reading
/// it was started by -- and held to the slot of `laid` whose verity
/// partition's top block its root hash is the digest of.
///
/// # Errors
///
/// [`Error::Esp`], [`Error::Unmarked`], [`Error::Read`] of its UKI or a
/// verity partition, [`Error::Unadmitted`], [`Error::Unrooted`] and
/// [`Error::Slot`].
pub fn good(
    esp: &Path,
    laid: &Laid,
    signers: &atomos_image::signed_data::Vouching,
) -> Result<Good, Error> {
    let (version, path) = Esp::at(esp).marked_good()?.ok_or_else(|| Error::Unmarked {
        esp: esp.to_path_buf(),
    })?;
    let uki = std::fs::read(&path).map_err(unread(&path))?;
    atomos_image::admission::admitted(&uki, signers).map_err(|refusal| Error::Unadmitted {
        uki: path.clone(),
        refusal,
    })?;
    let unrooted = |why: String| Error::Unrooted {
        uki: path.clone(),
        why,
    };
    let stated = crate::release::Stated::of_uki(&uki).and_then(|stated| stated.version);
    if stated.as_deref() != Some(version.as_str()) {
        return Err(unrooted(format!(
            "says the version {} in its signed os-release, and is named for {version}",
            stated.as_deref().unwrap_or("none")
        )));
    }
    // A UKI that carries no command line names no system on it.
    let cmdline = atomos_image::uki::carried(&uki, atomos_image::uki::Section::Cmdline)
        .map_or(std::borrow::Cow::Borrowed(""), String::from_utf8_lossy);
    let root = atomos_init::verity::system(&cmdline)
        .map_err(|error| unrooted(format!("names no system: {}", atomos_error::said(&error))))?;
    let root_hash =
        crate::release::root_hash(&uki).ok_or_else(|| unrooted("names no root hash".to_owned()))?;
    let mut holding = Vec::new();
    for slot in SlotName::ALL {
        let [_, verity] = &laid.slots[slot.index()];
        if tops(&root, verity)? {
            holding.push(slot);
        }
    }
    let [slot] = holding.as_slice() else {
        return Err(Error::Slot {
            disk: laid.disk.clone(),
            version,
            root_hash,
            held: holding.len(),
        });
    };
    Ok(Good {
        version,
        root,
        root_hash,
        slot: *slot,
    })
}

/// Whether the verity partition at `verity` holds the tree of the system
/// `root` names: its top block, at the tree's offset, hashed with the salt
/// to the root hash ([`Root::tops`]), as `atomos-init` finds a slot.
fn tops(root: &Root, verity: &Path) -> Result<bool, Error> {
    let top = root.top_of(verity).map_err(unread(verity))?;
    Ok(root.tops(&atomos_cryptography::digest::content(&top)))
}

/// What a read of `path` the system refused is said as.
fn unread(path: &Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
    move |source| Error::Read {
        path: path.to_path_buf(),
        source,
    }
}
