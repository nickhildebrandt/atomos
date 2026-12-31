// SPDX-License-Identifier: Apache-2.0

//! An installation medium: one for the project, carrying every machine it
//! installs (Q-324, [decision 0133]) -- each machine's system, its UKI and
//! the settings it is installed by,
//! and systemd-boot's menu to choose among them.
//!
//! | Partition | Type | Size |
//! | --- | --- | --- |
//! | ESP | EFI System, FAT32 | [`atomos_boot_disk::disk::ESP`], or larger where the machines' UKIs need it |
//! | `medium-1` | Root (x86-64) | the first machine's system image, to the mebibyte |
//! | `medium-1-verity` | Root verity (x86-64) | its hash tree and parity, to the mebibyte |
//! | `medium-2`, ... | | each further machine's, in the project's order |
//!
//! The firmware starts systemd-boot at the fallback path, which shows one
//! entry a machine ([`entry`]), titled by its name, and starts the one
//! chosen -- and none where nobody chooses: the menu waits for a choice
//! however long it is left ([`MENU`], [`loader_conf`]), as an entry
//! writes over whole disks and the person's choice of a machine is the
//! consent to it. An entry starts its machine's UKI
//! in atomos Setup's profile ([`crate::pcr::SETUP_PROFILE`], decision
//! 0260), never its system: Setup installs the machine onto the disks its
//! settings ([`settings`]) name, by their serials, and starts it again from
//! them. The entry's UKI is the machine's own, signed by the project's db
//! key as every machine's is (Q-405), and its system is the partition pair
//! whose verity partition's top block its root hash is the digest of:
//! `atomos-init` finds it on any disk, among any number, as it finds a slot
//! ([`crate::disk`]).
//!
//! A medium holds one version of each machine and no second slot: what an
//! installed machine keeps of its versions is the update's fallback, never
//! a medium's (Q-324). Each system's partitions are as large as its image,
//! to the mebibyte, and an image larger than a slot is refused, as the
//! machine it installs could not hold it. The medium is laid out in the
//! logical sectors of the disk it is written onto, by the same parametric
//! path as every disk ([`atomos_boot_disk::sector`]).
//!
//! [decision 0133]: ../../../docs/decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md

use atomos_boot_disk::disk::{ALIGNMENT, BOOT_FILE, aligned};
use atomos_boot_disk::gpt::{self, Guid, Kind, Partition, Table};
use atomos_boot_disk::sector;
use atomos_fat::write as fat;

use crate::disk::{self, Error, derived};
use crate::entries::{self, Act, ENTRIES, Entry, Unversioned, Version};
use crate::sparse::Extent;

/// How long systemd-boot's menu waits for a choice: until one is made,
/// never starting an entry by itself (`menu-force`, loader.conf(5)). A
/// medium left in a machine that starts from it installs nothing; the
/// first machine is only where the menu's highlight begins.
pub const MENU: &str = "menu-force";

/// Where systemd-boot reads its settings on the ESP.
pub const LOADER_CONF: &str = crate::entries::LOADER_CONF;

/// Where the machines' UKIs and settings are, a directory a machine
/// ([`directory`]).
pub const MACHINES: &str = "EFI/atomos";

/// What a machine's settings are called in its directory ([`settings`]).
pub const SETTINGS: &str = "settings.yml";

/// One machine on the medium: its name, its UKI, its version, its boot
/// loader -- the first machine's is the medium's -- the settings it is
/// installed by, and how large its system and its verity partition are.
/// The system's bytes are no part of it: they go where [`Laid::placed`]
/// places them, from the files its build wrote, so that a medium of many
/// machines is never held in memory whole.
#[derive(Debug, Clone, Copy)]
pub struct Carried<'a> {
    /// The machine's name: its entry's title and file, and its directory.
    pub machine: &'a str,
    /// Its UKI, signed.
    pub uki: &'a [u8],
    /// Its version, the moment of its build's inputs, as its UKI's
    /// `.osrel` says it.
    pub version: &'a str,
    /// systemd-boot, signed as the UKI is.
    pub loader: &'a [u8],
    /// Its settings, as `atomos-settings` reads them: the disks atomos
    /// Setup installs it onto, by their serials, and its wiring.
    pub settings: &'a [u8],
    /// How large its system image is, in bytes.
    pub image: u64,
    /// How large its verity partition is, in bytes.
    pub verity: u64,
    /// The files that make its version one its writer takes (Q-471): the
    /// manifest an administrator signed for it and the approval of it the
    /// velocity brake asked, by the names the writer asks for them
    /// (`manifest`, `approval.<SHA-256>`), in its directory ([`signed`]);
    /// none for a machine that takes no updates.
    pub signed: &'a [(&'a str, &'a [u8])],
}

/// The menu's files, made from the machines before the medium is laid out,
/// whose ESP holds them as it holds the UKIs: borrowed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Menu {
    /// systemd-boot's settings ([`loader_conf`]).
    pub conf: String,
    /// Each machine's entry, in the order the medium carries them.
    pub entries: Vec<String>,
}

impl Menu {
    /// The menu of `carried`.
    ///
    /// # Errors
    ///
    /// [`Unversioned`] for a machine whose version is none.
    pub fn of(carried: &[Carried<'_>]) -> Result<Self, Unversioned> {
        Ok(Self {
            conf: loader_conf(carried.first().map_or("", |first| first.machine)),
            entries: carried
                .iter()
                .enumerate()
                .map(|(number, carried)| entry_text(number + 1, carried.machine, carried.version))
                .collect::<Result<_, _>>()?,
        })
    }
}

/// What goes onto the medium.
#[derive(Debug, Clone, Copy)]
pub struct Medium<'a> {
    /// The size of the disk's logical sector, as for every disk.
    pub sector: sector::Size,
    /// The disk's identifier, drawn by the caller: two media are two disks.
    pub guid: Guid,
    /// The ESP's identifier.
    pub esp: Guid,
    /// The machines, in the project's order: the menu begins on the first.
    pub carried: &'a [Carried<'a>],
    /// Their menu, [`Menu::of`] them.
    pub menu: &'a Menu,
    /// The whole disk, in its sectors, where it is larger than the medium:
    /// the backup table goes at its end.
    pub whole: Option<u64>,
}

/// Where each partition starts, in sectors, and how large the disk is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placed {
    /// The size of the sectors every number here counts.
    pub sector: sector::Size,
    /// The ESP's first sector and its size.
    pub esp: (u64, u64),
    /// Each machine's system and verity partition: first sector and size.
    pub systems: Vec<[(u64, u64); 2]>,
    /// The whole disk, in sectors.
    pub sectors: u64,
}

impl Placed {
    /// How large the disk is, in bytes.
    #[must_use]
    pub fn bytes(&self) -> u64 {
        self.sectors * self.sector.bytes()
    }
}

/// The identifier of `machine`'s entry, `gw.conf`: its file's name, which
/// systemd-boot's `default`, its `LoaderEntryOneShot` variable and the
/// `LoaderEntrySelected` it says it started name it by.
#[must_use]
pub fn entry_id(machine: &str) -> String {
    format!("{machine}.conf")
}

/// Where `machine`'s entry lies on the ESP: `loader/entries/gw.conf`
/// ([`entry_id`]).
#[must_use]
pub fn entry(machine: &str) -> String {
    format!("{ENTRIES}/{}", entry_id(machine))
}

/// The directory of `machine`'s files on the ESP, `EFI/atomos/gw`: its
/// UKI and its settings.
#[must_use]
pub fn directory(machine: &str) -> String {
    format!("{MACHINES}/{machine}")
}

/// Where `machine`'s UKI of `version` lies on the ESP:
/// `EFI/atomos/gw/atomos_20261209t0130z.efi`, named as an installed
/// machine's is ([`atomos_boot_disk::disk::boot_image`]) in a directory of the machine's.
#[must_use]
pub fn boot_image(machine: &str, version: &str) -> String {
    format!(
        "{}/{}.efi",
        directory(machine),
        atomos_boot_disk::disk::version_name(version)
    )
}

/// Where `machine`'s settings lie, beside its UKI:
/// `EFI/atomos/gw/settings.yml`, which atomos Setup, started for it, reads
/// as it reads an installed machine's own.
#[must_use]
pub fn settings(machine: &str) -> String {
    format!("{}/{SETTINGS}", directory(machine))
}

/// Where `machine`'s file `file` that makes its version one its writer takes
/// lies, beside its UKI: `EFI/atomos/gw/manifest` ([`Carried::signed`]).
#[must_use]
pub fn signed(machine: &str, file: &str) -> String {
    format!("{}/{file}", directory(machine))
}

/// systemd-boot's settings for a medium whose first machine is `first`:
/// the menu shown until a machine is chosen ([`MENU`]), its highlight on
/// the first machine's entry.
#[must_use]
pub fn loader_conf(first: &str) -> String {
    format!("timeout {MENU}\ndefault {}\n", entry_id(first))
}

/// The entry of `machine`'s `version`, the `number`th on the medium, as
/// every entry atomos writes is written ([`entries::text`]): titled by the
/// act -- atomos Setup installing the machine over its disks -- and the
/// version, sorted by its place in the project -- systemd-boot otherwise
/// sorts entries by their names, backwards -- its UKI started in atomos
/// Setup's profile.
fn entry_text(number: usize, machine: &str, version: &str) -> Result<String, Unversioned> {
    Ok(entries::text(&Entry {
        act: Act::Install { machine },
        version: Version::new(version)?,
        sort_key: &format!("atomos-{number:03}"),
        efi: &boot_image(machine, version),
        profile: crate::pcr::SETUP_PROFILE,
    }))
}

/// The names of the `number`th machine's two partitions, from one.
fn names(number: usize) -> [String; 2] {
    [
        format!("medium-{number}"),
        format!("medium-{number}-verity"),
    ]
}

/// Work out where everything goes, in sectors of `sector`'s size: the ESP
/// as large as the files it holds need, at least [`atomos_boot_disk::disk::ESP`]; each
/// system's two partitions after it, each as large as what it holds to the
/// mebibyte, the verity partition where its system ends.
#[must_use]
pub fn place(carried: &[Carried<'_>], menu: &Menu, sector: sector::Size) -> Placed {
    let one = sector.bytes();
    let alignment = aligned(sector);
    // What the files take in four-kibibyte clusters, and as much again in
    // sixty-fourths for the tables -- a cluster's four bytes twice -- and
    // the directories, and a margin: a gibibyte holds every UKI of a few
    // machines.
    let files = carried
        .iter()
        .flat_map(|carried| {
            [
                carried.uki.len(),
                carried.loader.len(),
                carried.settings.len(),
            ]
            .into_iter()
            .chain(carried.signed.iter().map(|(_, bytes)| bytes.len()))
        })
        .chain(menu.entries.iter().map(String::len))
        .chain([menu.conf.len()])
        .map(|bytes| (bytes as u64).next_multiple_of(4096))
        .sum::<u64>();
    let esp_bytes = (files + files / 64 + (32 << 20))
        .next_multiple_of(ALIGNMENT)
        .max(atomos_boot_disk::disk::ESP);
    let esp = (alignment, esp_bytes / one);
    let mut next = esp.0 + esp.1;
    let systems = carried
        .iter()
        .map(|carried| {
            let image = carried.image.next_multiple_of(ALIGNMENT) / one;
            let verity = carried.verity.next_multiple_of(ALIGNMENT) / one;
            let placed = [(next, image), (next + image, verity)];
            next += image + verity;
            placed
        })
        .collect();
    let sectors = (next + gpt::Written::reserved_at_the_end(sector)).next_multiple_of(alignment);
    Placed {
        sector,
        esp,
        systems,
        sectors,
    }
}

/// A medium laid out: its table, its ESP, and the systems it carries.
#[derive(Debug)]
pub struct Laid<'a> {
    placed: Placed,
    table: gpt::Written,
    esp: fat::Volume<'a>,
}

/// Lay the medium out.
///
/// # Errors
///
/// [`Error::Unmachined`] for a medium of no machine; [`Error::Oversized`]
/// for a system larger than a slot; [`Error::Smaller`] for a disk smaller
/// than the medium; and what the ESP or the table refused.
pub fn lay_out<'a>(medium: &Medium<'a>) -> Result<Laid<'a>, Error> {
    let Some(first) = medium.carried.first() else {
        return Err(Error::Unmachined);
    };
    for carried in medium.carried {
        disk::holds(carried.image, carried.verity)?;
    }
    let mut placed = place(medium.carried, medium.menu, medium.sector);
    if let Some(whole) = medium.whole {
        if whole < placed.sectors {
            return Err(Error::Smaller {
                whole,
                laid: placed.sectors,
            });
        }
        placed.sectors = whole;
    }

    let mut files: Vec<(String, &'a [u8])> = vec![
        (BOOT_FILE.to_owned(), first.loader),
        (LOADER_CONF.to_owned(), medium.menu.conf.as_bytes()),
    ];
    for (carried, text) in medium.carried.iter().zip(&medium.menu.entries) {
        let (machine, version) = (carried.machine, carried.version);
        files.push((entry(machine), text.as_bytes()));
        files.push((boot_image(machine, version), carried.uki));
        files.push((settings(machine), carried.settings));
        for (file, bytes) in carried.signed {
            files.push((signed(machine, file), bytes));
        }
    }
    let esp = fat::written(
        files
            .iter()
            .map(|(path, contents)| (path.as_str(), std::borrow::Cow::Borrowed(*contents))),
        fat::Layout {
            hidden: u32::try_from(placed.esp.0).unwrap_or(u32::MAX),
            sectors: u32::try_from(placed.esp.1).unwrap_or(u32::MAX),
            sector: medium.sector.fat(),
        },
        &fat::Format::ESP,
    )?;

    let mut partitions = vec![Partition {
        kind: Kind::EfiSystem,
        guid: medium.esp,
        first: placed.esp.0,
        sectors: placed.esp.1,
        name: "EFI System".to_owned(),
    }];
    for (number, pair) in placed.systems.iter().enumerate() {
        for ((kind, name), (first, sectors)) in [Kind::Root, Kind::RootVerity]
            .into_iter()
            .zip(names(number + 1))
            .zip(pair)
        {
            partitions.push(Partition {
                kind,
                guid: derived(medium.guid, &name),
                first: *first,
                sectors: *sectors,
                name,
            });
        }
    }
    let table = gpt::write(&Table {
        guid: medium.guid,
        sector: medium.sector,
        sectors: placed.sectors,
        partitions,
    })?;
    Ok(Laid { placed, table, esp })
}

impl Laid<'_> {
    /// How large the disk is, in bytes.
    #[must_use]
    pub fn bytes(&self) -> u64 {
        self.placed.bytes()
    }

    /// Where everything went.
    #[must_use]
    pub fn placed(&self) -> &Placed {
        &self.placed
    }

    /// What is laid out on the disk, in order: the table at the front, the
    /// ESP's pieces and the backup table at the end -- every format says the
    /// rest is noughts without storing it. Each system and its verity
    /// partition go where [`Laid::placed`] says, from their files.
    #[must_use]
    pub fn extents(&self) -> Vec<Extent<'_>> {
        let one = self.placed.sector.bytes();
        let back =
            (self.placed.sectors - gpt::Written::reserved_at_the_end(self.placed.sector)) * one;
        let mut extents = vec![Extent {
            at: 0,
            bytes: &self.table.front,
        }];
        extents.extend(self.esp.pieces.iter().map(|piece| Extent {
            at: self.placed.esp.0 * one + piece.at,
            bytes: &piece.bytes,
        }));
        extents.push(Extent {
            at: back,
            bytes: &self.table.back,
        });
        extents
    }
}
