// SPDX-License-Identifier: Apache-2.0

//! `atomos install --beside <disk>`: a machine installed onto a disk that
//! holds another system (decision 0061, roadmap M8.15).
//!
//! What may happen there is closed: the disk's ESP of a gibibyte or more is
//! shared, atomos writing only its own files -- systemd-boot and the
//! version's UKI under `EFI/atomos/`, the version's system entry under
//! `loader/entries/` that starts it (`atomos_image::entries`, roadmap
//! M8.32), and no entry of atomos Setup's, as the ESP's `loader.conf` is the
//! other system's (`entries_of`) -- the settings and the machine's ID --
//! and the fallback path where atomos owns it already, what was there before kept as
//! `EFI/atomos/previous.efi` -- and a boot entry that names atomos's
//! systemd-boot and hands it no load options, first in the firmware's boot
//! order ([`atomos_installer::firmware::boot_entry`]), which a disk whose fallback path another
//! system owns cannot start without (decision 0102); the four partitions of the two slots go into
//! the first free stretch that holds them, named and identified for where
//! they lie (`atomos_image::disk::SLOT_NAMES`, decision 0067), slot A
//! holding the system, which the root hash knows by its verity partition's
//! top block, and slot B left for the first update; and the table gains
//! those four entries, every entry it held kept byte for byte. No other
//! partition is moved, shrunk or written, and a disk without the room is
//! refused, naming what the slots need and what it has. So is a disk that
//! holds a partition named or identified as a slot's: another
//! installation's slots, whose names and identifiers a second set would
//! repeat, as both are derived from the disk's.
//!
//! What it will write is said in full before anything is, and confirmed by
//! the machine's name as every installation is; every byte written is read
//! back, and the other partitions' entries with it.
//!
//! Every refusal comes before the first byte: the ESP's changes are tried
//! in memory first, and one that would not fit is refused with what it
//! takes at its most. The writing is ordered so that a failure anywhere can
//! be undone, and is: slot A, read back; `EFI/atomos/previous.efi` given
//! back where the fallback path is atomos's, and atomos's files on the ESP
//! under eight-and-three names of their own that nothing starts; the
//! table's four entries, read back; then the files put in place, each
//! before what starts it -- the settings and the machine's ID, the
//! version's UKI, its system entry, systemd-boot under `EFI/atomos/`, and
//! the fallback path's last; then the boot entry and the boot order. What
//! each write wrote over is kept --
//! beside the cache, and the firmware's variables in memory -- and a
//! failure puts every byte back, the last first, and says what was written
//! and that it was undone. What a cut power leaves: before the files are
//! put in place, a disk that starts what it did, with slots and files
//! nothing names, and without the previous UKI where atomos owns the
//! fallback path; while they are, each file is either the old or the new
//! one, and clusters nobody's at worst, which `fsck.fat` gives back; and a
//! boot entry nothing names yet, or one first in the boot order.
//!
//! **The boot entry goes into this machine's firmware only where this
//! machine starts from the disk** ([`super::firmware::starts_from`]): its
//! firmware started it from the disk's ESP, another of its entries names
//! that ESP, or its root is on the disk. A disk that is a file -- an image
//! made on a build machine -- or one the command says is for another
//! machine (`--for-another-machine`) is started by that machine's firmware,
//! never by this one's, and its summary says which entry that firmware
//! needs, by its description and its path, where the fallback path is
//! another system's. Where it is: a block device this machine does not
//! start from, a machine UEFI did not start, and firmware variables
//! efivarfs does not show are refused, before the build; where atomos owns
//! the fallback path, the firmware starts that, and no entry is written
//! there. **Under
//! Secure Boot, the firmware's `db` must hold the project's db certificate**
//! ([`super::firmware::secure_boot`]), or the firmware would refuse
//! atomos's boot loader and start the other system; where Secure Boot is
//! off, the summary says so.
//!
//! The disk and the ESP are read and written past the kernel's page cache
//! ([`atomos_init::direct`]), the ESP through its own partition's device where
//! there is one, opened for this alone: a mount of it, or another program
//! holding it, is refused. The kernel learns of the slots' partitions at
//! the next start: telling it now takes an `ioctl` (`BLKPG`), which only
//! `unsafe` code can make, and §3 keeps that to `atomos-init`.

use std::fs::File;
use std::path::Path;

use atomos_error::{Context as _, Error};
use atomos_fat::edit::Editor;
use atomos_fat::medium::Medium;
use atomos_image::disk::{self, Beside, Owner, Present};
use atomos_image::entries::{self, Version};
use atomos_image::gpt::{self, Found, Held, Kind};
use atomos_image::load_option::{HardDrive, LoadOption, Node};
use atomos_image::medium::{Journal, Pretend};
use atomos_init::direct::{self, Alignment, Direct};
use atomos_installer::admission::{Disk, SharedDiskBeside};
use atomos_installer::firmware::boot_entry::BootEntries;
use atomos_installer::firmware::{Firmware, device_path};
use atomos_installer::install::{DEVICES, destination, external, machine_id};
use atomos_installer::installation::{Image, hardware_held};
use atomos_output::{Output, Summary};
use atomos_quantity_notation::{Notation, Stored};

use super::firmware::{self, SecureBoot};
use crate::assignment::Assigned;
use kernel::{esp_device, esp_known};
use starting::{Entry, Starting};

mod kernel;
mod starting;

/// Where atomos's own files go on a shared ESP: eight and three, as the
/// firmware and `atomos-init` find them in whichever case -- systemd-boot,
/// which starts the version's UKI ([`disk::boot_image`]) by its entries
/// ([`entries::path`]), and what the fallback path held before.
const LOADER_ON_THE_ESP: &str = disk::BESIDE_LOADER;
const PREVIOUS_ON_THE_ESP: &str = "EFI/ATOMOS/PREVIOUS.EFI";
const FALLBACK: &str = "EFI/BOOT/BOOTX64.EFI";

/// The most read of a file on a shared ESP to tell whether it is atomos's:
/// none of atomos's is larger than atomos's own ESP ([`disk::ESP`]), and
/// another system's volume may say any size for its files.
const LARGEST_OF_OURS: u32 = 1 << 30;

/// Where each is written first, whole, before it is put in place: under
/// eight-and-three names nothing starts -- systemd-boot takes only `.conf`
/// files under `loader/entries/` for entries, and starts a UKI only as an
/// entry names it. The system's entry is staged in `loader/entries/`, so
/// that it is renamed within its directory ([`entries::STAGED_SYSTEM`]);
/// `atomos-init`'s repair takes the name away where a cut left it.
const STAGED_UKI: &str = "EFI/ATOMOS/UKI.NEW";
const STAGED_SYSTEM_ENTRY: &str = entries::STAGED_SYSTEM;
const STAGED_LOADER: &str = "EFI/ATOMOS/ATOMOS.NEW";
const STAGED_SETTINGS: &str = "EFI/ATOMOS/SETTINGS.NEW";
const STAGED_ID: &str = "EFI/ATOMOS/MACHINE.NEW";
const STAGED_FALLBACK: &str = "EFI/BOOT/BOOTX64.NEW";

/// Where a partition's device is, by its numbers.
const DEVICE_NODES: &str = "/dev/block";

/// What is known before the build, which takes minutes: the machine, the
/// disk, and where everything goes on it -- each refusal said before then.
#[derive(Debug)]
pub(super) struct Prepared {
    machine: String,
    at: std::path::PathBuf,
    device: bool,
    file: File,
    /// How the disk is read and written: past the cache, aligned so, where
    /// it is a device.
    alignment: Alignment,
    /// The ESP's own partition, opened past the cache and for this alone,
    /// where the kernel has a device for it, and how it is aligned.
    esp: Option<(File, Alignment)>,
    plan: Plan,
    settings: Vec<u8>,
    /// The machine's configuration, which says what its image needs of
    /// the hardware.
    config: atomos_config::schema::Config,
    /// What atomos finds of its own on the shared ESP.
    ours: Ours,
    /// How the firmware starts atomos from the disk.
    starting: Starting,
    /// Whose hardware the disk is held to: this machine's, where the disk
    /// is a device fixed in it; another's where it is a file, carried by
    /// what anybody takes out, or the command says so.
    hardware: super::Destination,
    /// The hardware selection, the settings', said not detected where the
    /// disk is another machine's or its sockets are not on this one
    /// (decision 0133).
    selected: atomos_settings::Settings,
}

/// The machine `atomos install --beside` runs on, as it stands to the disk:
/// its firmware, the device its root is on, and whether the command says
/// the disk is for another machine.
#[derive(Debug)]
pub(super) struct Machine {
    firmware: Firmware,
    root: Option<(u32, u32)>,
    another: bool,
}

impl Machine {
    /// The machine this runs on, the disk for `another` where the command
    /// says so (`--for-another-machine`).
    pub(super) fn this(another: bool) -> Self {
        Self {
            firmware: Firmware::read(
                &atomos_uefi_variables::Variables::at(atomos_uefi_variables::EFIVARS),
                Path::new(atomos_mounts::MOUNTINFO),
            ),
            root: firmware::root_device(Path::new("/")),
            another,
        }
    }
}

/// Everything about installing the machine `place` describes beside the
/// systems on `at` that can be known before it is built; each refusal of
/// another machine's file of its project that told it nothing said on
/// `output` as the project is read.
///
/// # Errors
///
/// A place that is no machine, a configuration with a pool, a disk that is
/// none, a partition or of sectors not 512 bytes, a table atomos does not
/// edit, no ESP to share or no room, a mounted or held ESP, a partition
/// the kernel knows where the slots go, a boot entry `machine`'s firmware
/// cannot take or would never start ([`starting::of`]), or nobody there to
/// confirm.
pub(super) fn prepared(
    assigned: Assigned<'_>,
    (at, files): (&Path, Option<atomos_image::sector::Size>),
    (yes, machine_here, output): (bool, &Machine, &Output),
) -> Result<Prepared, Error> {
    let place = assigned.place();
    let (project, name) = super::of_a_project(place)?;
    let settings_at = assigned
        .settings()
        .context("an installation is of one machine: --settings names its file")?;
    let (selected, machine) = crate::machine::installed(settings_at, name)?;
    let config = project.alone(name, output)?.machine.config.into_config();
    super::keyed_by_setup_alone(name, &config)?;
    poolless(&config, at)?;
    // Admitted as every disk is, under the policy of a disk shared with
    // the systems on it: every fact of it the opened device's, by its
    // numbers -- a link in /dev/disk/by-id is named for a serial, not for
    // the device -- and what is written what was admitted.
    let admitted = atomos_installer::admission::admitted(at, &SharedDiskBeside, files)?;
    let (device, numbers) = (admitted.is_device(), admitted.numbers);
    let file = match admitted.disk {
        Disk::Device(file) | Disk::FileStandIn(file) => file,
    };
    let devices = Path::new(DEVICES);
    let alignment = direct::device_past_the_cache(&file, device, at)?;
    let plan = Plan::of(
        &Direct::new(&file, alignment),
        admitted.bytes,
        admitted.sector,
    )
    .with_context(|| format!("{}", at.display()))?;
    // The one partition written beneath a filesystem, admitted alone once
    // the disk's table says where it is -- before the build, as the disk.
    let esp = esp_known(at, (numbers, &plan), devices)?;
    let esp = esp_device(
        at,
        esp,
        (
            Path::new(DEVICE_NODES),
            &atomos_mounts::table().unwrap_or_default(),
        ),
    )?;
    let ours = {
        let disk = Direct::new(&file, alignment);
        let partition = esp_direct(esp.as_ref());
        Ours::found(esp_medium(&disk, partition.as_ref(), &plan), &plan)?
    };
    let certificate = super::finished::db_certificate(place);
    let starting = starting::of(
        (&plan, &ours),
        (at, device, numbers),
        machine_here,
        (devices, &certificate),
    )?;
    told(device, yes, &machine, at)?;
    let settings =
        std::fs::read(settings_at).with_context(|| format!("reading {}", settings_at.display()))?;
    let hardware = destination(
        machine_here.another,
        [(
            device,
            external(
                &atomos_pool_members::Places::this(),
                (device, numbers),
                devices,
            ),
        )],
    );
    Ok(Prepared {
        machine,
        at: at.to_path_buf(),
        device,
        file,
        alignment,
        esp,
        plan,
        settings,
        config,
        ours,
        starting,
        hardware,
        selected,
    })
}

/// The ESP's own partition read and written as it was opened
/// ([`esp_device`]), where there is one.
fn esp_direct(esp: Option<&(File, Alignment)>) -> Option<Direct<'_>> {
    esp.map(|(file, alignment)| Direct::new(file, *alignment))
}

/// The ESP of `plan`, through its own partition's device where there is
/// one, otherwise through the whole `disk`: the medium and where on it the
/// ESP begins.
fn esp_medium<'a>(
    disk: &'a Direct<'a>,
    partition: Option<&'a Direct<'a>>,
    plan: &Plan,
) -> (&'a dyn Medium, u64) {
    match partition {
        Some(partition) => (partition, 0),
        None => (disk, plan.bytes(plan.esp.0)),
    }
}

/// A run that would stop to ask, with nobody there to answer, refused
/// before the build (§6b): a device is written over only when confirmed.
fn told(device: bool, yes: bool, machine: &str, at: &Path) -> Result<(), Error> {
    if device && !yes && !atomos_tui::attended() {
        return Err(atomos_tui::Error::Unattended(format!(
            "installing {machine} beside the systems on {}",
            at.display()
        ))
        .into());
    }
    Ok(())
}

/// The machine `prepared` installed from the UKI at `built` and the system
/// its build wrote beside it: what will be written tried, said, confirmed,
/// written and read back -- what each write wrote over kept in `spools`, a
/// directory of the cache's, while it is written. What it wrote, for the
/// record beside a disk that is a file ([`super::Installed`]).
///
/// # Errors
///
/// A UKI with no slot, an ESP atomos cannot write or without the room, not
/// confirmed, or what went wrong writing or reading back -- every byte
/// written undone then.
pub(super) fn finished(
    prepared: Prepared,
    built: &Path,
    (yes, spools): (bool, &Path),
    output: &Output,
) -> Result<super::Installed, Error> {
    let Prepared {
        machine,
        at,
        device,
        file,
        alignment,
        esp,
        plan,
        settings,
        config,
        ours,
        starting,
        hardware,
        selected,
    } = prepared;
    let (uki, slot) = crate::slot::read(built)?;
    // Held as every installation holds it, by the installer's own holds, to
    // what the build recorded.
    let declared = atomos_modules::setup::declared(&config);
    let needs = crate::doctor::needs(built)?;
    let image = Image {
        declared: &declared,
        needs: &needs,
        uki: (built, &uki),
        system: slot.in_its_slot(),
    };
    hardware_held(&image, &hardware, &super::this_machine(), output)?;
    super::selection_said(output, &selected, &hardware, Path::new("/"));
    let system = slot.in_its_slot();
    let disk = Direct::new(&file, alignment);
    let esp_disk = esp_direct(esp.as_ref());
    let esp_at = esp_medium(&disk, esp_disk.as_ref(), &plan);
    let id = if ours.id.is_none() {
        Some(machine_id()?)
    } else {
        None
    };
    let version = Version::new(system.version)?;
    let entries = entries_of(version);
    let files = Files {
        uki: (&disk::boot_image(system.version), &uki),
        entries: &entries,
        loader: system.loader,
        settings: &settings,
        id: id.as_deref(),
        fallback: ours.fallback,
    };
    fits(esp_at, &plan, &files)?;
    output.summary(&plan.said(&at, (&ours, &starting), version));
    if device && !yes {
        super::typed(
            &format!(
                "The partitions above will be made on {} and atomos's files written on its ESP, \
                 to install {machine} beside what is there.",
                at.display()
            ),
            &machine,
            output,
        )?;
    }
    std::fs::create_dir_all(spools).with_context(|| format!("making {}", spools.display()))?;
    let route = output.route(format!("Install {machine} beside"));
    let writing = route.add(format!("Write the slots and the ESP of {}", at.display()));
    route.plan();
    let firmware = match &starting.entry {
        Some(Entry::Here(option, variables, ..)) => Some((BootEntries::of(variables), option)),
        Some(Entry::Elsewhere(..) | Entry::Unwritten(_)) | None => None,
    };
    let number = route.run(writing, || {
        written(
            &disk,
            esp_at,
            (&plan, system),
            &files,
            (spooled(spools)?, spooled(spools)?),
            firmware
                .as_ref()
                .map(|(entries, option)| (entries, *option, plan.esp_guid())),
        )
    })?;
    output.summary(&installed(
        &machine,
        (&ours, starting.entry.as_ref(), number),
        &at,
    ));
    Ok(super::Installed {
        built: built.to_path_buf(),
        files: if device { Vec::new() } else { vec![at] },
    })
}

/// A file in `directory` for what writes write over, its own and nobody
/// else's: made without a name (`O_TMPFILE`), readable by its owner alone,
/// so that it goes with the run however the run ends.
fn spooled(directory: &Path) -> Result<File, Error> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(atomos_syscall::fs::OFlags::TMPFILE.bits().cast_signed())
        .open(directory)
        .with_context(|| {
            format!(
                "making a file in {} for what is written over",
                directory.display()
            )
        })
}

/// The entries of `version` as an installation beside another system writes
/// them -- the system's alone, which counts no boots -- each where it goes
/// and its text ([`entries::installed`]). No entry of atomos Setup's: the
/// ESP's `loader.conf` is the other system's, so no `default` keeps
/// systemd-boot from starting Setup by itself once no system entry has a
/// try left, and Setup would write over the disks its settings name with
/// nobody choosing it -- until 06-setuprescue answers how Setup is reached
/// on a shared ESP (roadmap M8.32, M8.42).
fn entries_of(version: Version<'_>) -> [(String, String); 1] {
    [entries::Kind::System].map(|kind| {
        (
            entries::path(version, kind),
            entries::installed(version, kind),
        )
    })
}

/// What is put on the ESP: the version's UKI, where it goes and its bytes;
/// its entry ([`entries_of`]), the system's, which starts it; systemd-boot,
/// which starts the entry; the settings; the machine's ID where it has none
/// yet; and systemd-boot at the fallback path where atomos owns it.
struct Files<'a> {
    uki: (&'a str, &'a [u8]),
    entries: &'a [(String, String); 1],
    loader: &'a [u8],
    settings: &'a [u8],
    id: Option<&'a str>,
    fallback: bool,
}

/// Every file of `files` written whole under a name of its own -- where
/// atomos owns the fallback path, after `EFI/atomos/previous.efi` is given
/// back, which what the fallback path holds is to become: the room the
/// version before the one there held is the new version's.
fn staged(esp: &mut Editor<'_>, files: &Files<'_>) -> Result<(), atomos_fat::edit::Error> {
    if files.fallback {
        esp.removed(PREVIOUS_ON_THE_ESP)?;
    }
    esp.put(STAGED_UKI, files.uki.1)?;
    let [(_, system)] = files.entries;
    esp.put(STAGED_SYSTEM_ENTRY, system.as_bytes())?;
    esp.put(STAGED_LOADER, files.loader)?;
    esp.put(STAGED_SETTINGS, files.settings)?;
    if let Some(id) = files.id {
        esp.put(STAGED_ID, id.as_bytes())?;
    }
    if files.fallback {
        esp.put(STAGED_FALLBACK, files.loader)?;
    }
    Ok(())
}

/// Every file of `files` put in place, each before what starts it: the
/// settings and the machine's ID, the installation's mark that the
/// machine's SSH host key is to be made, the version's UKI, its system
/// entry, systemd-boot under `EFI/ATOMOS/`, and the fallback path's last --
/// what was there before becomes `EFI/ATOMOS/previous.efi`, by its
/// clusters, and the one that was that given back.
///
/// The mark is laid as on every disk atomos installs
/// ([`disk::HOST_KEY_TO_MAKE`]): installing is installing anew, whose first
/// start makes a key where none is sealed on the ESP, and a start that
/// opens a key sealed there takes the mark away (roadmap M4.276).
fn committed(esp: &mut Editor<'_>, files: &Files<'_>) -> Result<(), atomos_fat::edit::Error> {
    esp.renamed(STAGED_SETTINGS, super::SETTINGS_ON_THE_ESP, None)?;
    if files.id.is_some() {
        esp.renamed(STAGED_ID, atomos_init::esp::ID_FILE, None)?;
    }
    esp.put(disk::HOST_KEY_TO_MAKE, disk::HOST_KEY_TO_MAKE_SAYS)?;
    esp.renamed(STAGED_UKI, files.uki.0, None)?;
    let [(system, _)] = files.entries;
    esp.renamed(STAGED_SYSTEM_ENTRY, system, None)?;
    esp.renamed(STAGED_LOADER, LOADER_ON_THE_ESP, None)?;
    if files.fallback {
        esp.renamed(STAGED_FALLBACK, FALLBACK, Some(PREVIOUS_ON_THE_ESP))?;
    }
    Ok(())
}

/// Refused, before a byte is written, where the ESP at `esp` cannot hold
/// what `files` take at their most: every new file whole beside what it
/// replaces, until each is put in place and what it replaced given back.
/// Counted in clusters by doing it all in memory, every directory entry
/// and every cluster a directory grows by among them.
fn fits(esp: (&dyn Medium, u64), plan: &Plan, files: &Files<'_>) -> Result<(), Error> {
    let (medium, at) = esp;
    let bytes = plan.bytes(plan.esp.1);
    let volume = Editor::open(medium, at, bytes)?;
    let cluster = volume.cluster();
    let own = volume.clusters();
    let before = volume.in_use();
    // Room enough for every file twice, and the directories they need.
    let entries: usize = files.entries.iter().map(|(_, text)| text.len()).sum();
    let written =
        ((files.uki.1.len() + files.loader.len()) * 2 + files.settings.len() + entries) as u64;
    let room = u32::try_from(written.div_ceil(cluster) + 64).unwrap_or(u32::MAX);
    let trial = Pretend::over(medium, at + bytes);
    let mut tried = Editor::with_room(&trial, at, bytes, room)?;
    staged(&mut tried, files)?;
    committed(&mut tried, files)?;
    let most = tried.most_in_use();
    if most > own {
        return Err(Error::message(format!(
            "the EFI System Partition has {} free clusters of {cluster} bytes, and installing \
             takes {} more at its most -- each new file written whole before what it replaces is \
             given back, and what EFI/atomos/previous.efi held given back first: nothing has \
             been written. Make room on it, or install onto a disk of its own",
            own - before,
            most - before
        )));
    }
    Ok(())
}

/// Everything written onto `disk` and the ESP at `esp`, in an order a
/// failure can be undone from -- and undone where one comes: slot A of
/// `plan` holding `system`, read back; `files` on the ESP under names of
/// their own; the table's four entries, read back; the files put in place,
/// the fallback path's last; all of it read back, and on the disk past
/// every cache; and last, where it is given, the boot entry that names the
/// loader on the ESP of that GUID, first in the boot order of `firmware`,
/// whose number is returned -- never before what it starts has reached the
/// disk. What each write wrote over is kept in `spools`, and the
/// firmware's in memory; undone, every part of it is put back whatever
/// another part's putting back came to, and settled on the disk again.
fn written(
    disk: &dyn Medium,
    esp: (&dyn Medium, u64),
    (plan, system): (&Plan, disk::System<'_>),
    files: &Files<'_>,
    spools: (File, File),
    firmware: Option<(&BootEntries<'_>, &LoadOption, gpt::Guid)>,
) -> Result<Option<u16>, Error> {
    let journals = (
        Journal::over(disk, spools.0),
        Journal::over(esp.0, spools.1),
    );
    let mut done: Vec<&str> = Vec::new();
    let result = (|| -> Result<Option<u16>, Error> {
        let slot = |slot: usize| plan.bytes(plan.beside.slots[slot].0);
        journals.0.store(system.image, slot(0))?;
        journals.0.store(system.verity, slot(1))?;
        done.push("slot A's system and verity partition");
        slots_read_back(disk, plan, system)?;
        let bytes = plan.bytes(plan.esp.1);
        let mut volume = Editor::open(&journals.1, esp.1, bytes)?;
        staged(&mut volume, files)?;
        done.push("atomos's files on the ESP, under names of their own");
        let table = plan.found.with(&plan.partitions())?;
        // The backup first, on the disk, then the table at the front: cut
        // short before the front is whole, the front is the table as it was
        // and every reader takes it; cut short in it, the front fails its
        // checksum and every reader takes the backup, which holds the slots.
        journals
            .0
            .store(&table.back, plan.bytes(plan.sectors - plan.back()))?;
        journals.0.settled()?;
        journals.0.store(&table.front, 0)?;
        journals.0.settled()?;
        done.push("the slots' four entries in the partition table's backup and the table");
        table_read_back(disk, plan)?;
        committed(&mut volume, files)?;
        done.push("atomos's files put in place, the fallback path's last");
        esp_read_back(esp, plan, files)?;
        settled(&journals)?;
        done.push("all of it on the disk past every cache");
        Ok(firmware
            .map(|(entries, option, guid)| {
                entries.first(option, (guid, atomos_image::load_option::LOADER))
            })
            .transpose()?)
    })();
    let error = match result {
        Ok(number) => return Ok(number),
        Err(error) => error,
    };
    let what = if done.is_empty() {
        "part of slot A".to_owned()
    } else {
        done.join("; ")
    };
    let mut failed = firmware.map_or_else(Vec::new, |(entries, ..)| entries.undo());
    for undone in [journals.1.undo(), journals.0.undo()] {
        if let Err(why) = undone {
            failed.push(atomos_error::said(&why));
        }
    }
    if let Err(why) = settled(&journals) {
        failed.push(atomos_error::said(why.as_ref()));
    }
    if failed.is_empty() {
        return Err(error.context(format!(
            "installing failed, after writing {what}: every byte written was put back as it was"
        )));
    }
    Err(error.context(format!(
        "installing failed, after writing {what}, and putting it back failed too ({}): the disk \
         holds part of an installation -- its other systems are where they were, and atomos's \
         files on the ESP under names of their own start nothing",
        failed.join("; ")
    )))
}

/// What the `journals` wrote, on the disk and the ESP past every cache.
///
/// # Errors
///
/// What the disk said, as making sure it reached the disk.
fn settled(journals: &(Journal<'_>, Journal<'_>)) -> Result<(), Error> {
    journals
        .0
        .settled()
        .and_then(|()| journals.1.settled())
        .context("making sure it reached the disk")
}

/// What atomos finds of its own on the shared ESP: the machine's ID, which
/// is kept, and whether what the fallback path holds is atomos's -- a UKI
/// of atomos's, as a disk with no system in a slot carries one there, or
/// the systemd-boot an earlier installation put there and under
/// `EFI/atomos/`.
#[derive(Debug, Default)]
struct Ours {
    id: Option<Vec<u8>>,
    fallback: bool,
}

impl Ours {
    /// Looked for on the ESP at `esp` of `plan`.
    fn found(esp: (&dyn Medium, u64), plan: &Plan) -> Result<Self, Error> {
        let volume = Editor::open(esp.0, esp.1, plan.bytes(plan.esp.1))?;
        let id = within(volume.file(atomos_init::esp::ID_FILE, atomos_init::esp::ID_LONGEST))?;
        let loader = within(volume.file(LOADER_ON_THE_ESP, LARGEST_OF_OURS))?;
        let fallback = disk::owns_the_fallback(
            within(volume.file(FALLBACK, LARGEST_OF_OURS))?.as_deref(),
            loader.as_deref(),
        );
        Ok(Self { id, fallback })
    }
}

/// Slot A read back from `disk`: the system and its verity partition.
fn slots_read_back(disk: &dyn Medium, plan: &Plan, system: disk::System<'_>) -> Result<(), Error> {
    for (bytes, slot) in [(system.image, 0), (system.verity, 1)] {
        let mut read = vec![0u8; bytes.len()];
        disk.load(&mut read, plan.bytes(plan.beside.slots[slot].0))?;
        if read != bytes {
            return Err(Error::message("slot A read back is not what was written"));
        }
    }
    Ok(())
}

/// The table read back from `disk`: every entry it held before as it was,
/// and the four added.
fn table_read_back(disk: &dyn Medium, plan: &Plan) -> Result<(), Error> {
    let mut front = vec![0u8; gpt::front_bytes(plan.sector)];
    disk.load(&mut front, 0)?;
    let now = gpt::read(&front, plan.sector)?.held();
    let added = plan.partitions();
    if now.get(..plan.held.len()) != Some(&plan.held[..])
        || now.len() != plan.held.len() + added.len()
    {
        return Err(Error::message(
            "the partition table read back is not the one written",
        ));
    }
    Ok(())
}

/// The UKI, its entries and the boot loader of `files` read back from the
/// ESP at `esp`.
fn esp_read_back(esp: (&dyn Medium, u64), plan: &Plan, files: &Files<'_>) -> Result<(), Error> {
    let volume = Editor::open(esp.0, esp.1, plan.bytes(plan.esp.1))?;
    if !read_back(&volume, files.uki.0, files.uki.1)? {
        return Err(Error::message(
            "the UKI read back from the ESP is not the one built",
        ));
    }
    for (path, text) in files.entries {
        if !read_back(&volume, path, text.as_bytes())? {
            return Err(atomos_error::Error::message(format!(
                "the entry {path} read back from the ESP is not the one written"
            )));
        }
    }
    if !read_back(&volume, LOADER_ON_THE_ESP, files.loader)? {
        return Err(Error::message(
            "the boot loader read back from the ESP is not the one built",
        ));
    }
    Ok(())
}

/// Whether the file at `path` on `volume` holds `expected`, read no further
/// than its length.
fn read_back(
    volume: &Editor<'_>,
    path: &str,
    expected: &[u8],
) -> Result<bool, atomos_fat::edit::Error> {
    let most = u32::try_from(expected.len()).unwrap_or(u32::MAX);
    Ok(within(volume.file(path, most))?.as_deref() == Some(expected))
}

/// What a bounded read found, a file larger than its bound counted as none
/// of the reader's.
fn within(
    read: Result<Option<Vec<u8>>, atomos_fat::edit::Error>,
) -> Result<Option<Vec<u8>>, atomos_fat::edit::Error> {
    match read {
        Err(atomos_fat::edit::Error::Larger { .. }) => Ok(None),
        other => other,
    }
}

/// A configuration with a pool is installed on disks of its own: the pool's
/// members are whole partitions the machine creates it on (Q-370), and a
/// disk shared with another system has none to give.
fn poolless(config: &atomos_config::schema::Config, at: &Path) -> Result<(), Error> {
    if let Some(pool) = config.pools.first() {
        return Err(Error::message(format!(
            "the configuration declares the pool {}, whose members are disks of its own, and {} \
             holds another system: install the machine onto its pools' disks with --disk, or \
             beside the other system without a pool",
            pool.name.value,
            at.display()
        )));
    }
    Ok(())
}

/// Where everything goes, from the table found on the disk.
#[derive(Debug)]
struct Plan {
    found: Found,
    held: Vec<Held>,
    beside: Beside,
    /// The shared ESP's first sector and size.
    esp: (u64, u64),
    /// The disk, in sectors.
    sectors: u64,
    /// The size of its sectors, which its table counts in and is read in
    /// (decision 0133).
    sector: atomos_image::sector::Size,
}

impl Plan {
    /// The plan for the disk `disk` of `bytes`, of `sector`-byte sectors:
    /// its table read in them and held to its backup, the ESP to share, the
    /// free stretch the slots go into.
    fn of(
        disk: &dyn Medium,
        bytes: u64,
        sector: atomos_image::sector::Size,
    ) -> Result<Self, Error> {
        let sectors = bytes / sector.bytes();
        let back_sectors = gpt::Written::reserved_at_the_end(sector);
        let mut front = vec![0u8; gpt::front_bytes(sector)];
        disk.load(&mut front, 0)
            .context("reading its partition table")?;
        let found = gpt::read(&front, sector)?;
        let mut back =
            vec![0u8; usize::try_from(back_sectors * sector.bytes()).unwrap_or(usize::MAX)];
        disk.load(
            &mut back,
            sectors.saturating_sub(back_sectors) * sector.bytes(),
        )
        .context("reading the backup of its partition table")?;
        if !found.written_for(sectors) || !found.backed_by(&back) {
            return Err(Error::message(
                "its partition table's backup is not at its end or does not agree with it -- a \
                 disk copied onto a larger one, or a table half written -- and atomos edits only \
                 a table whose two copies agree: let a partitioning tool repair it first",
            ));
        }
        let held = found.held();
        let esp = Kind::EfiSystem.guid();
        let present: Vec<Present> = held
            .iter()
            .map(|partition| Present {
                first: partition.extent.first(),
                sectors: partition.extent.sectors(),
                owner: if partition.kind == esp {
                    Owner::Esp
                } else {
                    Owner::Foreign
                },
            })
            .collect();
        let beside = disk::beside(&present, found.usable(), sector)?;
        let slots = disk::slot_partitions(found.guid(), beside.slots);
        if let Some(there) = held.iter().find(|partition| {
            slots
                .iter()
                .any(|slot| slot.guid == partition.guid || slot.name == partition.name)
        }) {
            return Err(Error::message(format!(
                "partition {}, \"{}\", is a slot's already, by its name or its identifier: the \
                 slots' are derived from the disk's, so a second installation would repeat \
                 them, and the machine finds its slots by them -- take the other installation's \
                 slots away first, or rename them and give them new identifiers",
                there.number, there.name
            )));
        }
        let shared = &held[beside.esp];
        Ok(Self {
            esp: (shared.extent.first(), shared.extent.sectors()),
            found,
            held,
            beside,
            sectors,
            sector,
        })
    }

    /// How many bytes `sectors` of the disk are: where a sector starts, or
    /// how large a stretch of them is.
    fn bytes(&self, sectors: u64) -> u64 {
        sectors * self.sector.bytes()
    }

    /// How many sectors the table's backup at the disk's end takes.
    fn back(&self) -> u64 {
        gpt::Written::reserved_at_the_end(self.sector)
    }

    /// The partitions the slots are: named and identified for where they
    /// lie, once and for good -- the system goes into slot A's.
    fn partitions(&self) -> Vec<gpt::Partition> {
        disk::slot_partitions(self.found.guid(), self.beside.slots)
    }

    /// The shared ESP's unique GUID, which a boot entry names it by.
    fn esp_guid(&self) -> gpt::Guid {
        self.held[self.beside.esp].guid
    }

    /// The boot entry that starts atomos's systemd-boot from the shared
    /// ESP of the disk the firmware names by `disk` ([`LoadOption::atomos`]).
    fn option(&self, disk: &[Node]) -> LoadOption {
        let esp = &self.held[self.beside.esp];
        LoadOption::atomos(
            disk,
            HardDrive::of_a_gpt(
                esp.number,
                esp.guid,
                esp.extent.first(),
                esp.extent.sectors(),
            ),
            atomos_image::load_option::LOADER,
        )
    }

    /// What will be written on the shared ESP, said: atomos's files on it,
    /// `version`'s UKI and its system entry among them, the machine's ID
    /// where `ours` holds none, and the fallback path where it is atomos's.
    fn esp_said(&self, ours: &Ours, version: Version<'_>) -> String {
        let image = disk::boot_image(version.as_str());
        let system = entries::path(version, entries::Kind::System);
        let mut written = vec![
            "EFI/atomos/atomos.efi (systemd-boot)",
            &image,
            &system,
            "settings.yml",
        ];
        if ours.id.is_none() {
            written.push("machine.id");
        }
        if ours.fallback {
            written.push(
                "EFI/BOOT/BOOTX64.EFI (systemd-boot), the one before kept as \
                 EFI/atomos/previous.efi",
            );
        }
        format!(
            "shared, at {}: {}",
            Stored(self.bytes(self.esp.0)).exactly(&Notation::ENGLISH),
            written.join(", ")
        )
    }

    /// What will be written, said before anything is: the boot entry with
    /// it, where `starting` has one, and Secure Boot, where it was asked.
    fn said(
        &self,
        at: &Path,
        (ours, starting): (&Ours, &Starting),
        version: Version<'_>,
    ) -> Summary {
        let mut summary = Summary::new(format!("To be written on {}", at.display()));
        let (first, last) = (
            self.beside.slots[0].0,
            self.beside.slots[3].0 + self.beside.slots[3].1,
        );
        summary.row([
            "Slots".to_owned(),
            format!(
                "system A, verity A, system B, verity B: {} in free space, from {} to {}",
                Stored(self.bytes(last - first)).written(&Notation::ENGLISH),
                Stored(self.bytes(first)).exactly(&Notation::ENGLISH),
                Stored(self.bytes(last)).exactly(&Notation::ENGLISH)
            ),
        ]);
        summary.row(["ESP".to_owned(), self.esp_said(ours, version)]);
        match &starting.entry {
            Some(Entry::Here(option, _, why, named)) => summary.row([
                "Boot entry".to_owned(),
                format!(
                    "{option}, first in this machine's boot order -- {why}: {}; {}",
                    if ours.fallback {
                        "it hands atomos's boot loader no load options, where the firmware's own \
                         entries may hand theirs"
                    } else {
                        "the fallback path is another system's"
                    },
                    device_path::said(named)
                ),
            ]),
            Some(Entry::Elsewhere(option, why)) => summary.row([
                "Boot entry".to_owned(),
                format!(
                    "none written -- {why}: the firmware the disk starts on needs {option} first \
                     in its boot order"
                ),
            ]),
            Some(Entry::Unwritten(why)) => summary.row([
                "Boot entry".to_owned(),
                format!(
                    "none written -- {why}: the firmware starts the disk by its fallback path, \
                     EFI/BOOT/BOOTX64.EFI, systemd-boot"
                ),
            ]),
            None => &mut summary,
        };
        match &starting.secure_boot {
            Some(SecureBoot::Trusted(certificate)) => summary.row([
                "Secure Boot".to_owned(),
                format!(
                    "on: this machine's db holds the project's db certificate, {}",
                    certificate.display()
                ),
            ]),
            Some(SecureBoot::Off) => summary.row([
                "Secure Boot",
                "off: this machine's firmware starts atomos's boot loader without checking its \
                 signature",
            ]),
            None => &mut summary,
        };
        let esp = Kind::EfiSystem.guid();
        for other in self.held.iter().filter(|held| held.kind != esp) {
            summary.row([
                "Untouched".to_owned(),
                format!(
                    "{}, {} at {}",
                    if other.name.is_empty() {
                        "a partition with no name"
                    } else {
                        &other.name
                    },
                    Stored(self.bytes(other.extent.sectors())).written(&Notation::ENGLISH),
                    Stored(self.bytes(other.extent.first())).exactly(&Notation::ENGLISH)
                ),
            ]);
        }
        summary
    }
}

/// What an installation beside another system says when it is done: what
/// the firmware starts it by -- the fallback path atomos owns, or the boot
/// entry `entry` written under `number`, or one it needs.
fn installed(
    machine: &str,
    (ours, entry, number): (&Ours, Option<&Entry>, Option<u16>),
    at: &Path,
) -> Summary {
    let mut summary = Summary::new("Installed");
    summary.row(["Machine", machine]);
    summary.row(["Disk", &at.display().to_string()]);
    summary.row([
        "Machine ID",
        if ours.id.is_some() {
            "kept, as the ESP held it"
        } else {
            "made anew"
        },
    ]);
    let started = match (entry, number) {
        (Some(Entry::Here(option, ..)), Some(number)) => format!(
            "EFI/atomos/atomos.efi, systemd-boot, by the boot entry {}, {option}, first in this \
             machine's boot order: {}",
            atomos_uefi_variables::Name::boot_entry(number),
            if ours.fallback {
                "the fallback path atomos owns, EFI/BOOT/BOOTX64.EFI, is systemd-boot too; what \
                 was there before is EFI/atomos/previous.efi"
            } else {
                "the fallback path is another system's and stays as it was"
            }
        ),
        (Some(Entry::Elsewhere(option, why)), _) => format!(
            "EFI/atomos/atomos.efi, systemd-boot, once the firmware the disk starts on has the \
             boot entry {option} first in its boot order -- none was written: {why}. The \
             fallback path is another system's and stays as it was"
        ),
        // `written` returns the number wherever it was handed the firmware
        // to write into: an entry for here without one is never asked.
        (None | Some(Entry::Here(..) | Entry::Unwritten(_)), _) => {
            "EFI/BOOT/BOOTX64.EFI, the fallback path atomos \
                                              owns: systemd-boot; what was there before is \
                                              EFI/atomos/previous.efi"
                .to_owned()
        }
    };
    summary.row(["Starts from".to_owned(), started]);
    summary
}

#[cfg(test)]
pub(crate) mod tests;
