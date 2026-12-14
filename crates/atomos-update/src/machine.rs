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
use atomos_vault::administrator::Administrator;

use crate::settings::Settings;

/// The name the device-mapper gives the verified root, as `atomos-init`
/// makes it (`atomos_init::verity::NAME`).
pub const VERIFIED_ROOT: &str = "root";

/// Where the kernel lists its block devices.
const BLOCK: &str = "sys/class/block";

/// Where `atomos-init` writes the version the machine runs.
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
    /// No UKI of the running version that names a root hash.
    #[error(
        "no UKI of the running version on the ESP names a root hash: this machine was not \
         started from a slot, and an update is written only beside one"
    )]
    Unrooted,
    /// The ESP's UKIs could not be listed.
    #[error(transparent)]
    Esp(#[from] crate::esp::Error),
    /// Not started from a slot of a disk the kernel knows.
    #[error("{why}: the machine runs from no slot an update could leave alone")]
    Slotless {
        /// What was found instead.
        why: String,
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
    /// `/etc/os-release` from the name of the UKI it started from.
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

    /// The root hash the running system was verified against: what the
    /// signed command line of the running version's UKI on the ESP names --
    /// the UKI that started it. Read there, and not from `/proc/cmdline`,
    /// which the writer's sandbox does not show (`ProcSubset=pid`).
    ///
    /// # Errors
    ///
    /// As [`Machine::version`]; [`Error::Esp`], [`Error::Read`] or
    /// [`Error::Unrooted`].
    pub fn root_hash(&self) -> Result<[u8; 32], Error> {
        let version = self.version()?;
        let esp = crate::esp::Esp::at(&self.path(ESP));
        for (of, path) in esp.images_of_versions()? {
            if of != version {
                continue;
            }
            let image = std::fs::read(&path).map_err(|source| Error::Read { path, source })?;
            let named = atomos_image::uki::carried(&image, atomos_image::uki::Section::Cmdline)
                .ok()
                .and_then(|line| std::str::from_utf8(line).ok())
                .and_then(|line| {
                    line.split_ascii_whitespace()
                        .find_map(|word| word.strip_prefix("roothash="))
                })
                .and_then(|value| hex::decode(value).ok()?.try_into().ok());
            if let Some(root_hash) = named {
                return Ok(root_hash);
            }
        }
        Err(Error::Unrooted)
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
