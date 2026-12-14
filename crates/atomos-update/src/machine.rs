// SPDX-License-Identifier: Apache-2.0

//! The running machine as the updater finds it: what the build told it, the
//! version it runs and the root hash it was started with, the slot it runs
//! in and the free one -- each read from where systemd, the kernel, udev
//! and `atomos-init` put it, under a root that is `/` on a machine and a
//! test's directory in a test.
//!
//! The slot it runs in is the one whose partitions the verified root reads:
//! the kernel shows the device-mapper's device `atomos-init` made,
//! [`VERIFIED_ROOT`], and the partitions beneath it under
//! `/sys/class/block` -- what the kernel itself holds, read without
//! `/run`, which the writer's unit does not see beyond the fetcher's
//! socket (decision 0067). The two slots are named by where they lie on the disk, A then B
//! ([`SlotName`]), and so are their partitions, once and for good
//! ([`disk::SLOT_NAMES`]): udev links each slot's partitions by its name
//! under [`LINKS`], as [`Machine::linked`] -- which reads the disk's table,
//! as udev may -- says. The writer reads only the links: its unit is
//! started under a slot's name, one instance a slot, and allowed to open
//! that slot's two partitions and no other device -- the disk's table
//! least of all, which no update changes.

use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};

use atomos_image::disk::{self, Slot};
use atomos_image::gpt;
use atomos_vault::administrator::{Administrator, Day};

use crate::settings::Settings;

/// The name the device-mapper gives the verified root, as `atomos-init`
/// makes it (`atomos_init::verity::NAME`).
pub const VERIFIED_ROOT: &str = "root";

/// Where the kernel lists its block devices.
const BLOCK: &str = "sys/class/block";

/// Where `atomos-init` writes the version the machine runs: the name of the
/// UKI systemd-boot started.
const OS_RELEASE: &str = "etc/os-release";

/// Where the ESP the machine started from is mounted (decision 0061).
pub const ESP: &str = "efi";

/// Where the firmware's variables are, under the root: efivarfs.
pub const EFIVARS: &str = "sys/firmware/efi/efivars";

/// Where udev links each slot's partitions of the disk the machine started
/// from: `a`, `a-verity`, `b` and `b-verity`.
pub const LINKS: &str = "/dev/disk/atomos";

/// A sector, as every table atomos reads counts them.
pub const SECTOR: u64 = 512;

/// The table at the front of a disk: the protective MBR, the header and the
/// entries.
const FRONT: usize = 34 * 512;

/// What the updater could not find out about the machine.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file it reads could not be read.
    #[error("reading {}", path.display())]
    Read {
        /// Which.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
    /// The update's settings do not read.
    #[error("the update's settings")]
    Settings(#[from] crate::settings::Error),
    /// The administrators do not read.
    #[error("the administrators the image carries")]
    Administrators(#[from] crate::administrators::Error),
    /// No version said.
    #[error(
        "/etc/os-release says no IMAGE_VERSION: this machine was not started from a version's \
         UKI, which atomos-init names it by"
    )]
    Unversioned,
    /// What `atomos-init` recorded of the root hash is not one.
    #[error(
        "{} holds no root hash as atomos-init writes it: what the system was verified against \
         is not known, so no version it runs is proven, and an update is written only beside a \
         system that is",
        path.display()
    )]
    Unrooted {
        /// The record.
        path: PathBuf,
    },
    /// A file it records could not be written.
    #[error("writing {}", path.display())]
    Write {
        /// Which.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
    /// The record of the last version proven and marked good is not one.
    #[error(
        "{} holds no version on a line, as atomos-update floor raise records the last version \
         proven and marked good: while the minimum is ahead of the clock, the check of the \
         boot's assessment fails for it, closed, until a version marked good records itself \
         again",
        path.display()
    )]
    Unrecorded {
        /// The record.
        path: PathBuf,
    },
    /// Not started from a slot of a disk the kernel knows.
    #[error("{why}: the machine runs from no slot an update could leave alone")]
    Slotless {
        /// What was found instead.
        why: String,
    },
    /// The minimum version the TPM holds could not be read, or is not the
    /// counter's.
    #[error(
        "the minimum version this machine's TPM holds, as atomos-update-floor.service read it \
         into {}",
        atomos_image::floor::DIRECTORY
    )]
    Floor(#[source] atomos_image::floor::Error),
    /// The minimum version the TPM holds was not read.
    #[error(
        "the minimum version this machine's TPM holds was not read: atomos-update-floor.service \
         left nothing readable at {} -- the unit has not run, or what is there is not its -- \
         and nothing is judged without it",
        path.display()
    )]
    Unfloored {
        /// What was not there.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
    /// A disk whose table atomos does not edit.
    #[error("the table of {}", disk.display())]
    Table {
        /// The disk.
        disk: PathBuf,
        /// What is wrong with it.
        #[source]
        source: gpt::Malformed,
    },
}

/// One of the two slots, by where it lies on the disk: A first, then B.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotName {
    /// The first.
    A,
    /// The second.
    B,
}

impl SlotName {
    /// Both, in the order they lie on the disk.
    pub const ALL: [Self; 2] = [Self::A, Self::B];

    /// The word it is named by: an instance of the writer's unit, and its
    /// system partition's link under [`LINKS`].
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::A => "a",
            Self::B => "b",
        }
    }

    /// The links of its system partition and its verity partition, by
    /// their names under [`LINKS`].
    #[must_use]
    pub fn links(self) -> [String; 2] {
        [self.word().to_owned(), format!("{}-verity", self.word())]
    }

    /// The slot `word` names.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|slot| slot.word() == word)
    }
}

impl std::fmt::Display for SlotName {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.word())
    }
}

/// The running machine, under `root`.
#[derive(Debug, Clone)]
pub struct Machine {
    root: PathBuf,
}

/// The disk the machine started from, and its two slots, as its table
/// says: what udev links the slots' partitions by.
#[derive(Debug, Clone)]
pub struct Disk {
    /// The disk's device.
    pub device: PathBuf,
    /// Its table, as read.
    pub table: gpt::Found,
    /// Its two slots, A then B.
    pub slots: [Slot; 2],
}

/// The version the machine runs, and what proves it (decision 0078).
#[derive(Debug)]
pub struct Runs {
    /// The name of the UKI systemd-boot started ([`Machine::version`]).
    pub version: String,
    /// Who signed the manifest that proves it, or why none does.
    pub proof: Result<String, crate::proof::Unproven>,
}

impl Machine {
    /// The machine under `root`: `/`, or a test's directory.
    #[must_use]
    pub fn under(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
        }
    }

    /// `relative` under the root.
    #[must_use]
    pub fn path(&self, relative: &str) -> PathBuf {
        self.root.join(relative)
    }

    /// The text of `relative`.
    fn text(&self, relative: &str) -> Result<String, Error> {
        let path = self.path(relative);
        std::fs::read_to_string(&path).map_err(|source| Error::Read { path, source })
    }

    /// What the build told the updater.
    ///
    /// # Errors
    ///
    /// [`Error::Read`] or [`Error::Settings`].
    pub fn settings(&self) -> Result<Settings, Error> {
        Ok(crate::settings::read(&self.text(crate::settings::FILE)?)?)
    }

    /// The administrators the image carries.
    ///
    /// # Errors
    ///
    /// [`Error::Read`] or [`Error::Administrators`].
    pub fn administrators(&self) -> Result<Vec<Administrator>, Error> {
        Ok(crate::administrators::read(
            &self.text(crate::administrators::FILE)?,
        )?)
    }

    /// The version the machine runs, as `atomos-init` wrote it into
    /// `/etc/os-release` from the name of the UKI it started from: a name
    /// nothing signs, which [`Machine::runs`] holds to the manifest signed
    /// for it before anything is judged by it (decision 0078).
    ///
    /// # Errors
    ///
    /// [`Error::Read`] or [`Error::Unversioned`].
    pub fn version(&self) -> Result<String, Error> {
        self.text(OS_RELEASE)?
            .lines()
            .find_map(|line| line.strip_prefix("IMAGE_VERSION="))
            // A moment, written in capitals, whatever case the boot
            // loader said its entry in.
            .map(|value| value.trim_matches('"').to_ascii_uppercase())
            .filter(|value| !value.is_empty())
            .ok_or(Error::Unversioned)
    }

    /// The version the machine runs ([`Machine::version`]), and whether the
    /// manifest an administrator signed for it, beside its UKI on the ESP,
    /// proves it ([`crate::proof`]): signed by one of the administrators
    /// the image lists, for this project and machine, for that version, and
    /// naming the root hash the running system was verified against
    /// ([`Machine::root_hash`]) -- what booted, not a file on the ESP. None
    /// there is refused where the TPM's minimum is anchored
    /// ([`atomos_image::floor::Floor::anchored`]).
    ///
    /// # Errors
    ///
    /// What [`Machine::version`], [`Machine::settings`],
    /// [`Machine::administrators`], [`Machine::floor`] and
    /// [`Machine::root_hash`] refuse: what a proof is asked of, not the
    /// proof.
    pub fn runs(&self) -> Result<Runs, Error> {
        let version = self.version()?;
        let settings = self.settings()?;
        let administrators = self.administrators()?;
        let floor = self.floor()?;
        let anchored = floor.anchored().then(|| crate::floor::day(floor));
        let booted = self.root_hash()?;
        let proof = crate::proof::proven(
            &crate::proof::Started {
                version: &version,
                booted: &booted,
                esp: &self.path(ESP),
            },
            &crate::verifier::Ed25519 {
                administrators: &administrators,
            },
            &settings,
            anchored,
        );
        Ok(Runs { version, proof })
    }

    /// Whether chrony set the clock this start, as the unit that reads the
    /// minimum asked it and recorded under
    /// [`atomos_image::floor::DIRECTORY`] ([`atomos_image::floor::SYNCHRONISED`]):
    /// what says the day the clock gives is today, and no firmware's clock
    /// set back (decision 0078).
    #[must_use]
    pub fn synchronised(&self) -> bool {
        use atomos_image::floor::{DIRECTORY, SYNCHRONISED};
        self.path(DIRECTORY.trim_start_matches('/'))
            .join(SYNCHRONISED)
            .is_file()
    }

    /// The last version a manifest proved and the machine marked good, as
    /// `atomos-update floor raise` recorded it under
    /// [`atomos_image::floor::STATE`] ([`Machine::record_proven`]): none
    /// where nothing was recorded.
    ///
    /// # Errors
    ///
    /// [`Error::Read`] for a record that does not read, and
    /// [`Error::Unrecorded`] for one that is not a version on a line.
    pub fn proven(&self) -> Result<Option<String>, Error> {
        let path = self.proven_at();
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(source) => return Err(Error::Read { path, source }),
        };
        text.strip_suffix('\n')
            .filter(|version| crate::floor::day_of(version).is_some())
            .filter(|version| version.bytes().all(|byte| byte.is_ascii_alphanumeric()))
            .map(|version| Some(version.to_owned()))
            .ok_or(Error::Unrecorded { path })
    }

    /// `version`, proven and marked good, recorded as the last such
    /// ([`Machine::proven`]) where it is later than the one recorded, or
    /// none or no version is: written beside and renamed over it, synced,
    /// so that a power cut leaves the one or the other. Whether it was
    /// recorded.
    ///
    /// # Errors
    ///
    /// [`Error::Write`] where it could not be written.
    pub fn record_proven(&self, version: &str) -> Result<bool, Error> {
        if self
            .proven()
            .ok()
            .flatten()
            .is_some_and(|recorded| recorded.as_str() >= version)
        {
            return Ok(false);
        }
        let path = self.proven_at();
        let staged = path.with_extension("new");
        let written = std::fs::File::create(&staged)
            .and_then(|mut file| {
                std::io::Write::write_all(&mut file, format!("{version}\n").as_bytes())?;
                file.sync_all()
            })
            .and_then(|()| std::fs::rename(&staged, &path))
            .and_then(|()| {
                path.parent().map_or(Ok(()), |directory| {
                    std::fs::File::open(directory)?.sync_all()
                })
            });
        written.map_err(|source| Error::Write { path, source })?;
        Ok(true)
    }

    /// Where [`Machine::proven`] is recorded, under the root.
    fn proven_at(&self) -> PathBuf {
        self.path(atomos_image::floor::STATE.trim_start_matches('/'))
            .join(atomos_image::floor::PROVEN)
    }

    /// The minimum version the machine's TPM holds, as its unit read it
    /// into [`atomos_image::floor::DIRECTORY`] (decision 0078): read there,
    /// as the writer's sandbox reaches no TPM, and held to be the counter
    /// atomos defines by the Name the TPM gives it. Where the TPM refused
    /// the unit, the cause it recorded ([`atomos_image::floor::refused`]) --
    /// an index of another kind at the handle named before it.
    ///
    /// # Errors
    ///
    /// [`Error::Unfloored`] where the unit left nothing -- the unit has not
    /// run -- and [`Error::Floor`] where the TPM refused it, or what it left
    /// is not the counter.
    pub fn floor(&self) -> Result<atomos_image::floor::Floor, Error> {
        use atomos_image::floor::{COUNT, DIRECTORY, FAILED, PUBLIC, named, read, refused};
        let directory = DIRECTORY.trim_start_matches('/');
        let left = |file: &str| {
            let path = self.path(&format!("{directory}/{file}"));
            match std::fs::read(&path) {
                Ok(bytes) => Ok(Some(bytes)),
                Err(source) if source.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(source) => Err(Error::Unfloored { path, source }),
            }
        };
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
        let public = left(PUBLIC)?;
        if let Some(failed) = left(FAILED)? {
            if let Some(public) = &public {
                named(&text(public)).map_err(Error::Floor)?;
            }
            return Err(Error::Floor(refused(&text(&failed))));
        }
        let unfloored = |file: &str| Error::Unfloored {
            path: self.path(&format!("{directory}/{file}")),
            source: std::io::ErrorKind::NotFound.into(),
        };
        let public = public.ok_or_else(|| unfloored(PUBLIC))?;
        let count = left(COUNT)?.ok_or_else(|| unfloored(COUNT))?;
        read(&text(&public), &count).map_err(Error::Floor)
    }

    /// The minimum version the machine's TPM holds ([`Machine::floor`]), as
    /// it stands on `today` -- by the clock chrony set, where the writer and
    /// the raise judge it.
    ///
    /// # Errors
    ///
    /// What [`Machine::floor`] refuses.
    pub fn minimum(&self, today: Day) -> Result<crate::floor::Minimum, Error> {
        Ok(crate::floor::Minimum::of(self.floor()?, today))
    }

    /// The root hash the running system was verified against, as
    /// `atomos-init` recorded it at [`atomos_init::slot::ROOT_HASH`] from
    /// what it gave dm-verity -- the root hash of the signed command line of
    /// the UKI that booted, whatever its file on the ESP is named: what the
    /// manifest of the version that runs is held to ([`crate::proof`]), and
    /// what an update's is told apart from. Read there, and not from
    /// `/proc/cmdline`, which the writer's sandbox does not show
    /// (`ProcSubset=pid`), nor from a UKI on the ESP, which is a file chosen
    /// by a name nothing signs.
    ///
    /// # Errors
    ///
    /// [`Error::Read`], or [`Error::Unrooted`] for what is not one root
    /// hash written as `atomos-init` writes it.
    pub fn root_hash(&self) -> Result<[u8; 32], Error> {
        let path = self.path(atomos_init::slot::ROOT_HASH);
        let text = std::fs::read_to_string(&path).map_err(|source| Error::Read {
            path: path.clone(),
            source,
        })?;
        text.strip_suffix('\n')
            .filter(|digits| {
                digits
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            })
            .and_then(|digits| hex::decode(digits).ok()?.try_into().ok())
            .ok_or(Error::Unrooted { path })
    }

    /// The partitions the verified root reads, by the kernel's names for
    /// them and their numbers, `259:2` -- the system's, then its verity
    /// partition's, as the kernel lists them beneath the device-mapper's
    /// device [`VERIFIED_ROOT`].
    fn running(&self) -> Result<Vec<(String, String)>, Error> {
        let block = self.path(BLOCK);
        let verified = self
            .block_devices()?
            .into_iter()
            .map(|name| block.join(name))
            .find(|device| {
                std::fs::read_to_string(device.join("dm/name"))
                    .is_ok_and(|name| name.trim() == VERIFIED_ROOT)
            })
            .ok_or_else(|| Error::Slotless {
                why: format!("the kernel shows no verified root, {VERIFIED_ROOT:?}"),
            })?;
        let slaves = verified.join("slaves");
        let mut beneath: Vec<String> = std::fs::read_dir(&slaves)
            .map_err(|source| Error::Read {
                path: slaves.clone(),
                source,
            })?
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().into_string().ok())
            .collect();
        beneath.sort();
        let numbers: Vec<(String, String)> = beneath
            .into_iter()
            .filter_map(|name| {
                let numbers = std::fs::read_to_string(block.join(&name).join("dev")).ok()?;
                Some((name, numbers.trim().to_owned()))
            })
            .collect();
        if numbers.is_empty() {
            return Err(Error::Slotless {
                why: format!(
                    "the kernel shows no partition beneath {}",
                    verified.display()
                ),
            });
        }
        Ok(numbers)
    }

    /// Where the partition udev links as `link` under [`LINKS`] is, under
    /// the root.
    #[must_use]
    pub fn link(&self, link: &str) -> PathBuf {
        self.path(LINKS.trim_start_matches('/')).join(link)
    }

    /// The numbers of the device udev links as `link`, as the kernel shows
    /// them.
    fn linked_numbers(&self, link: &str) -> Result<String, Error> {
        let path = self.link(link);
        let target = std::fs::read_link(&path).map_err(|source| Error::Read {
            path: path.clone(),
            source,
        })?;
        let name = target.file_name().ok_or_else(|| Error::Slotless {
            why: format!("{} points at {}", path.display(), target.display()),
        })?;
        let numbers = self.path(BLOCK).join(name).join("dev");
        std::fs::read_to_string(&numbers)
            .map(|read| read.trim().to_owned())
            .map_err(|source| Error::Read {
                path: numbers,
                source,
            })
    }

    /// The slot the machine does not run from, by the links udev made: the
    /// one neither of whose partitions the verified root reads.
    ///
    /// # Errors
    ///
    /// [`Error::Slotless`] where the verified root reads from neither slot,
    /// or from both; [`Error::Read`] for a link or a number that could not
    /// be read.
    pub fn free_slot(&self) -> Result<SlotName, Error> {
        let running: Vec<String> = self
            .running()?
            .into_iter()
            .map(|(_, numbers)| numbers)
            .collect();
        let mut free = Vec::new();
        for slot in SlotName::ALL {
            let [system, verity] = slot.links();
            let numbers = [self.linked_numbers(&system)?, self.linked_numbers(&verity)?];
            if !numbers.iter().any(|numbers| running.contains(numbers)) {
                free.push(slot);
            }
        }
        match free.as_slice() {
            [slot] => Ok(*slot),
            _ => Err(Error::Slotless {
                why: format!(
                    "the verified root reads {}, which is not one slot's",
                    running.join(" and ")
                ),
            }),
        }
    }

    /// The disk the machine started from, its table and its two slots --
    /// what udev, which may read any disk, links the slots' partitions by.
    ///
    /// # Errors
    ///
    /// [`Error::Slotless`] where the root was read from no partition of a
    /// disk whose table holds two slots, one of them it; [`Error::Table`]
    /// for a table atomos does not read; [`Error::Read`] for what could not
    /// be read.
    pub fn disk(&self) -> Result<Disk, Error> {
        let slotless = |why: String| Error::Slotless { why };
        let running = self.running()?;
        let (disk_name, number) = self.partition_of(&running[0].0)?;
        let device = self.path("dev").join(&disk_name);
        let opened = std::fs::File::open(&device).map_err(|source| Error::Read {
            path: device.clone(),
            source,
        })?;
        let mut front = vec![0u8; FRONT];
        opened
            .read_exact_at(&mut front, 0)
            .map_err(|source| Error::Read {
                path: device.clone(),
                source,
            })?;
        let table = gpt::read(&front).map_err(|source| Error::Table {
            disk: device.clone(),
            source,
        })?;
        let slots = disk::slots(&table).ok_or_else(|| {
            slotless(format!(
                "the table of {} does not hold two slots",
                device.display()
            ))
        })?;
        if !slots
            .iter()
            .any(|slot| [slot.system.number, slot.verity.number].contains(&number))
        {
            return Err(slotless(format!(
                "the verified root reads partition {number} of {}, which is neither slot's",
                device.display()
            )));
        }
        Ok(Disk {
            device,
            table,
            slots,
        })
    }

    /// What udev links the block device the kernel names `kernel` by under
    /// [`LINKS`]: a slot's name for its system partition, and the name and
    /// `-verity` for its verity partition, of the disk the machine started
    /// from -- nothing for any other device.
    ///
    /// # Errors
    ///
    /// As [`Machine::disk`]: a machine that runs from no slot has no links.
    pub fn linked(&self, kernel: &str) -> Result<Option<String>, Error> {
        // A name of the kernel's, which never holds a path.
        if kernel.is_empty() || kernel.contains('/') || kernel.starts_with('.') {
            return Ok(None);
        }
        let disk = self.disk()?;
        let disk_name = disk
            .device
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default();
        let number: Option<u32> = std::fs::read_to_string(
            self.path(BLOCK)
                .join(disk_name)
                .join(kernel)
                .join("partition"),
        )
        .ok()
        .and_then(|read| read.trim().parse().ok());
        Ok(number.and_then(|number| {
            SlotName::ALL
                .into_iter()
                .zip(&disk.slots)
                .find_map(|(name, slot)| {
                    let [system, verity] = name.links();
                    if slot.system.number == number {
                        Some(system)
                    } else if slot.verity.number == number {
                        Some(verity)
                    } else {
                        None
                    }
                })
        }))
    }

    /// The names of the kernel's block devices, in order.
    fn block_devices(&self) -> Result<Vec<String>, Error> {
        let block = self.path(BLOCK);
        let mut names: Vec<String> = std::fs::read_dir(&block)
            .map_err(|source| Error::Read {
                path: block.clone(),
                source,
            })?
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().into_string().ok())
            .collect();
        names.sort();
        Ok(names)
    }

    /// The disk the partition the kernel names `partition` is on, by its
    /// name, and the partition's number on it.
    fn partition_of(&self, partition: &str) -> Result<(String, u32), Error> {
        let block = self.path(BLOCK);
        let names = self.block_devices()?;
        let read = |path: PathBuf| std::fs::read_to_string(path).unwrap_or_default();
        let number: u32 = read(block.join(partition).join("partition"))
            .trim()
            .parse()
            .map_err(|_| Error::Slotless {
                why: format!("{partition} is a whole disk, not a slot's partition"),
            })?;
        let disk = names
            .iter()
            .find(|name| block.join(name).join(partition).is_dir())
            .ok_or_else(|| Error::Slotless {
                why: format!("the kernel names no disk {partition} is a partition of"),
            })?;
        let size = read(block.join(disk).join("queue/logical_block_size"));
        if size.trim() != SECTOR.to_string() {
            return Err(Error::Slotless {
                why: format!(
                    "{disk} has sectors of {} bytes, and a slot is written on disks of {SECTOR}",
                    size.trim()
                ),
            });
        }
        Ok((disk.clone(), number))
    }
}
