// SPDX-License-Identifier: Apache-2.0

//! `atomos install --beside <disk>`: a machine installed onto a disk that
//! holds another system (decision 0061, roadmap M8.15).
//!
//! What may happen there is closed: the disk's ESP of a gibibyte or more is
//! shared, atomos writing only its own files -- systemd-boot under
//! `EFI/atomos/`, the version's UKI under `EFI/Linux/`, which systemd-boot
//! starts (decision 0061), the settings and the machine's ID -- and the
//! fallback path where atomos owns it already, what was there before kept as
//! `EFI/atomos/previous.efi` -- where another system owns it, a boot entry
//! that names atomos's systemd-boot, first in the firmware's boot order
//! ([`super::boot_entry`]); the four partitions of the two slots go into
//! the first free stretch that holds them, slot A holding the system under
//! the UUIDs its root hash names and slot B `_empty`; and the table gains
//! those four entries, every entry it held kept byte for byte. No other
//! partition is moved, shrunk or written, and a disk without the room is
//! refused, naming what the slots need and what it has.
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
//! version's UKI, systemd-boot under `EFI/atomos/`, and the fallback
//! path's last; then, where the fallback path is another system's, the
//! boot entry and the boot order. What each write wrote over is kept --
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
//! needs, by its description and its path. A block device this machine
//! does not start from, a machine UEFI did not start, and firmware
//! variables efivarfs does not show are refused, before the build. **Under
//! Secure Boot, the firmware's `db` must hold the project's db certificate**
//! ([`super::firmware::secure_boot`]), or the firmware would refuse
//! atomos's boot loader and start the other system; where Secure Boot is
//! off, the summary says so.
//!
//! The disk and the ESP are read and written past the kernel's page cache
//! ([`super::direct`]), the ESP through its own partition's device where
//! there is one, opened for this alone: a mount of it, or another program
//! holding it, is refused. The kernel learns of the slots' partitions at
//! the next start: telling it now takes an `ioctl` (`BLKPG`), which only
//! `unsafe` code can make, and §3 keeps that to `atomos-init`.

use std::fs::File;
use std::path::Path;

use anyhow::{Context as _, Result};
use atomos_image::disk::{self, Beside, Owner, Present};
use atomos_image::gpt::{self, Found, Held, Kind};
use atomos_image::load_option::{HardDrive, LoadOption};
use atomos_image::medium::{Journal, Pretend};
use atomos_init::esp::medium::Medium;
use atomos_init::esp::shared::Shared;
use atomos_output::{Output, Summary};

use super::boot_entry::Efivars;
use super::direct::{self, Direct};
use super::firmware::{self, Firmware, SecureBoot};
use crate::{Where, reading};

/// A sector, as every table this edits counts them.
const SECTOR: u64 = 512;

/// The table at the front of a disk: the protective MBR, the header, the
/// entries.
const FRONT: usize = 34 * 512;

/// The backup at its end: the entries and the header.
const BACK: u64 = 33;

/// Where atomos's own files go on a shared ESP: eight and three, as the
/// firmware and `atomos-init` find them in whichever case -- systemd-boot,
/// which starts the version's UKI under `EFI/Linux/`
/// ([`disk::boot_image`]), and what the fallback path held before.
const LOADER_ON_THE_ESP: &str = disk::BESIDE_LOADER;
const PREVIOUS_ON_THE_ESP: &str = "EFI/ATOMOS/PREVIOUS.EFI";
const FALLBACK: &str = "EFI/BOOT/BOOTX64.EFI";

/// Where each is written first, whole, before it is put in place: under
/// eight-and-three names nothing starts -- systemd-boot takes only `.efi`
/// files under `EFI/Linux/` for UKIs.
const STAGED_UKI: &str = "EFI/Linux/UKI.NEW";
const STAGED_PROOF: &str = "EFI/Linux/MANIFEST.NEW";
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
    /// The ESP's own partition, opened past the cache and for this alone,
    /// where the kernel has a device for it.
    esp: Option<File>,
    plan: Plan,
    settings: Vec<u8>,
    /// The machine's configuration, which says whether its version is
    /// proven by a manifest beside its UKI (decision 0078).
    config: atomos_config::schema::Config,
    /// What atomos finds of its own on the shared ESP.
    ours: Ours,
    /// How the firmware starts atomos from the disk.
    starting: Starting,
    /// Whose hardware the disk is held to: this machine's, where the disk
    /// is a device fixed in it; another's where it is a file, carried by
    /// what anybody takes out, or the command says so.
    hardware: super::Destination,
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
            firmware: Firmware::found(
                Path::new(atomos_init::esp::EFIVARS),
                &atomos_mounts::table().unwrap_or_default(),
            ),
            root: firmware::root_device(Path::new("/")),
            another,
        }
    }
}

/// How the firmware starts atomos from the disk, decided before the build:
/// the boot entry, where the fallback path is another system's; and, where
/// this machine starts from the disk, whether its Secure Boot lets it.
#[derive(Debug, Default)]
struct Starting {
    entry: Option<Entry>,
    secure_boot: Option<SecureBoot>,
}

/// Everything about installing the machine `place` describes beside the
/// systems on `at` that can be known before it is built.
///
/// # Errors
///
/// A place that is no machine, a configuration with a pool, a disk that is
/// none, a partition or of sectors not 512 bytes, a table atomos does not
/// edit, no ESP to share or no room, a mounted or held ESP, a partition
/// the kernel knows where the slots go, a boot entry `machine`'s firmware
/// cannot take or would never start ([`starting`]), or nobody there to
/// confirm.
pub(super) fn prepared(
    place: &reading::Place,
    asked: &Where<'_>,
    at: &Path,
    (yes, machine_here): (bool, &Machine),
) -> Result<Prepared> {
    let reading::Place::Machine { project, name, .. } = place else {
        anyhow::bail!(
            "{} is no machine of a project: an installation is of a project's machine",
            place.file().display()
        );
    };
    let settings_at = asked
        .settings
        .context("an installation is of one machine: --settings names its file")?;
    let (_, machine) = crate::machine::installed(settings_at, name)?;
    let (config, _) = reading::assembled(project, name)?;
    poolless(&config, at)?;
    // Every fact of the disk is the opened device's, by its numbers: a link
    // in /dev/disk/by-id is named for a serial, not for the device.
    let opened = super::opened(at, true)?;
    direct::past_the_cache(&opened.file, opened.device)?;
    let devices = Path::new(super::DEVICES);
    whole_disk(at, opened.numbers, devices)?;
    let plan = Plan::of(&Direct::over(&opened.file), opened.bytes)
        .with_context(|| format!("{}", at.display()))?;
    let esp = unmounted(
        at,
        (opened.numbers, &plan),
        devices,
        &atomos_mounts::table().unwrap_or_default(),
    )?;
    let esp = esp_device(esp.as_deref(), Path::new(DEVICE_NODES))?;
    let (file, device) = (opened.file, opened.device);
    let ours = {
        let disk = Direct::over(&file);
        let partition = esp.as_ref().map(Direct::over);
        Ours::found(esp_medium(&disk, partition.as_ref(), &plan), &plan)?
    };
    let certificate = super::finished::db_certificate(place, asked.keys);
    let starting = starting(
        (&plan, &ours),
        (at, device, opened.numbers),
        machine_here,
        (devices, &certificate),
    )?;
    told(device, yes, &machine, at)?;
    let settings =
        std::fs::read(settings_at).with_context(|| format!("reading {}", settings_at.display()))?;
    Ok(Prepared {
        machine,
        at: at.to_path_buf(),
        device,
        file,
        esp,
        plan,
        settings,
        config,
        ours,
        starting,
        hardware: super::destination(
            machine_here.another,
            [(
                device,
                super::external(
                    &atomos_pools::Machine::this(),
                    (device, opened.numbers),
                    devices,
                ),
            )],
        ),
    })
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
        None => (disk, plan.esp.0 * SECTOR),
    }
}

/// Why no boot entry is written into this machine's firmware, of a disk
/// that is a file.
const A_FILE: &str =
    "the disk is a file, which the firmware of the machine it is put in starts, never this one's";

/// Why none is, of a disk the command says is for another machine.
const FOR_ANOTHER: &str = "the disk is for another machine (--for-another-machine), whose \
                           firmware this one cannot reach";

/// How the firmware starts atomos from the disk `at` -- a `device` of the
/// kernel's `numbers` or a file -- planned as `plan`, atomos's own on its ESP
/// `ours`: where the fallback path is another system's, a boot entry --
/// into `machine`'s firmware where it starts from the disk, said for
/// another's where the disk is a file or for another machine; and where
/// `machine` starts from the disk, its Secure Boot held to the project's db
/// certificate at `certificate`. The block devices are under `devices`.
///
/// # Errors
///
/// A boot entry needed for a disk of this machine whose firmware UEFI did
/// not start, whose variables efivarfs does not show, or which does not
/// start from the disk -- each with what to do; Secure Boot that would
/// refuse atomos's boot loader ([`firmware::secure_boot`]); or a variable
/// that cannot be read.
fn starting(
    (plan, ours): (&Plan, &Ours),
    (at, device, numbers): (&Path, bool, (u32, u32)),
    machine: &Machine,
    (devices, certificate): (&Path, &Path),
) -> Result<Starting> {
    let needed = !ours.fallback;
    let option = plan.option();
    let elsewhere = |why| Starting {
        entry: needed.then(|| Entry::Elsewhere(option.clone(), why)),
        secure_boot: None,
    };
    if !device {
        return Ok(elsewhere(A_FILE));
    }
    if machine.another {
        return Ok(elsewhere(FOR_ANOTHER));
    }
    let efivars_at = match (&machine.firmware, needed) {
        (Firmware::Variables(efivars_at), _) => efivars_at,
        (_, false) => return Ok(Starting::default()),
        (Firmware::Unmounted(efivars_at), true) => anyhow::bail!(
            "this machine's firmware variables are not mounted at {}, where atomos's boot entry \
             is written -- the fallback path of {}'s ESP is another system's: mount them, `mount \
             -t efivarfs efivarfs {}`, and install again, or give --for-another-machine where the \
             disk is for another machine; nothing has been written",
            efivars_at.display(),
            at.display(),
            efivars_at.display()
        ),
        (Firmware::Absent, true) => anyhow::bail!(
            "this machine was not started by UEFI, so it has no firmware to write atomos's boot \
             entry into, and the fallback path of {}'s ESP is another system's: nothing here \
             would start atomos from it. Give --for-another-machine where the disk is for a \
             machine UEFI starts; nothing has been written",
            at.display()
        ),
    };
    let efivars = Efivars::at(efivars_at);
    let starts = firmware::starts_from(
        &efivars,
        (plan.esp_guid(), numbers),
        (machine.root, devices),
    )?;
    let Some(why) = starts else {
        if needed {
            anyhow::bail!(
                "{} is not a disk this machine starts from -- no boot entry of its firmware names \
                 its ESP, and its root is not on it -- so atomos's boot entry would go into the \
                 firmware of a machine that never starts the disk. Give --for-another-machine \
                 where the disk is for another machine, and the summary names the entry its \
                 firmware needs; nothing has been written",
                at.display()
            );
        }
        return Ok(Starting::default());
    };
    Ok(Starting {
        entry: needed.then(|| Entry::Here(option, efivars_at.clone(), why)),
        secure_boot: Some(firmware::secure_boot(&efivars, certificate)?),
    })
}

/// The ESP's own partition, by its `numbers` under `nodes`, opened past the
/// cache and for this alone -- `O_EXCL`, which the kernel refuses where it is
/// mounted or another program holds it so; nothing where the kernel has no
/// device for it, and the ESP is written through the whole disk, past its
/// cache too.
fn esp_device(numbers: Option<&str>, nodes: &Path) -> Result<Option<File>> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let Some(node) = numbers.map(|numbers| nodes.join(numbers)) else {
        return Ok(None);
    };
    if !node.exists() {
        return Ok(None);
    }
    let flags = rustix::fs::OFlags::EXCL | rustix::fs::OFlags::DIRECT;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(flags.bits().cast_signed())
        .open(&node)
        .map_err(|error| held(&node, error))?;
    Ok(Some(file))
}

/// Why the ESP's partition at `node` could not be opened for this alone:
/// held, where the kernel says it is busy.
fn held(node: &Path, error: std::io::Error) -> anyhow::Error {
    if error.raw_os_error() == Some(rustix::io::Errno::BUSY.raw_os_error()) {
        return anyhow::anyhow!(
            "the ESP, {}, is mounted or held by another program, and nothing has been written: \
             what is written beneath a filesystem in use its driver writes over again -- \
             unmount it, or close what holds it",
            node.display()
        );
    }
    anyhow::Error::new(error).context(format!("opening the ESP, {}", node.display()))
}

/// A run that would stop to ask, with nobody there to answer, refused
/// before the build (§6b): a device is written over only when confirmed.
fn told(device: bool, yes: bool, machine: &str, at: &Path) -> Result<()> {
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
/// directory of the cache's, while it is written.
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
) -> Result<()> {
    let Prepared {
        machine,
        at,
        device,
        file,
        esp,
        plan,
        settings,
        config,
        ours,
        starting,
        hardware,
    } = prepared;
    let (uki, slot) = crate::slot::read(built)?;
    super::hardware_held(&config, built, (&hardware, super::this_machine()), output)?;
    let proof = super::proof_beside(&config, built, &uki, slot.in_its_slot().version)?;
    let system = slot.in_its_slot();
    let disk = Direct::over(&file);
    let esp_disk = esp.as_ref().map(Direct::over);
    let esp_at = esp_medium(&disk, esp_disk.as_ref(), &plan);
    let id = if ours.id.is_none() {
        Some(super::fresh_machine_id()?)
    } else {
        None
    };
    let files = Files {
        uki: (&disk::boot_image(system.version), &uki),
        proof: proof
            .as_deref()
            .map(|proof| (disk::boot_manifest(system.version), proof)),
        loader: system.loader,
        settings: &settings,
        id: id.as_deref(),
        fallback: ours.fallback,
    };
    fits(esp_at, &plan, &files)?;
    output.summary(&plan.said(
        &at,
        (&ours, &starting),
        (system.version, files.proof.is_some()),
    ));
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
        Some(Entry::Here(option, at, _)) => Some((Efivars::at(at), option)),
        Some(Entry::Elsewhere(..)) | None => None,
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
                .map(|(efivars, option)| (efivars, *option, plan.esp_guid())),
        )
    })?;
    output.summary(&installed(
        &machine,
        (&ours, starting.entry.as_ref(), number),
        &at,
    ));
    Ok(())
}

/// The boot entry the firmware starts atomos by, where the fallback path of
/// the ESP it shares is another system's ([`atomos_image::disk::owns_the_fallback`]):
/// [`LoadOption::atomos`] on the ESP, and where it goes.
#[derive(Debug)]
enum Entry {
    /// Into the firmware of the machine this runs on, through efivarfs at
    /// the place: it starts from the disk, for the reason said
    /// ([`firmware::starts_from`]).
    Here(LoadOption, std::path::PathBuf, &'static str),
    /// Into the firmware the disk starts on, which this installation cannot
    /// reach -- said, with why.
    Elsewhere(LoadOption, &'static str),
}

/// A file in `directory` for what writes write over, its own and nobody
/// else's: made without a name (`O_TMPFILE`), readable by its owner alone,
/// so that it goes with the run however the run ends.
fn spooled(directory: &Path) -> Result<File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::TMPFILE.bits().cast_signed())
        .open(directory)
        .with_context(|| {
            format!(
                "making a file in {} for what is written over",
                directory.display()
            )
        })
}

/// What is put on the ESP: the version's UKI, where it goes and its bytes;
/// the manifest that proves its version, for a machine that takes updates
/// (decision 0078); systemd-boot, which starts it; the settings; the
/// machine's ID where it has none yet; and systemd-boot at the fallback
/// path where atomos owns it.
struct Files<'a> {
    uki: (&'a str, &'a [u8]),
    proof: Option<(String, &'a [u8])>,
    loader: &'a [u8],
    settings: &'a [u8],
    id: Option<&'a str>,
    fallback: bool,
}

/// Every file of `files` written whole under a name of its own -- where
/// atomos owns the fallback path, after `EFI/atomos/previous.efi` is given
/// back, which what the fallback path holds is to become: the room the
/// version before the one there held is the new version's.
fn staged(esp: &mut Shared<'_>, files: &Files<'_>) -> Result<(), atomos_init::esp::shared::Error> {
    if files.fallback {
        esp.removed(PREVIOUS_ON_THE_ESP)?;
    }
    esp.put(STAGED_UKI, files.uki.1)?;
    if let Some((_, proof)) = &files.proof {
        esp.put(STAGED_PROOF, proof)?;
    }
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
/// settings and the machine's ID, the manifest that proves the version --
/// so that no UKI lies there without it -- the version's UKI, systemd-boot under
/// `EFI/atomos/`, and the fallback path's last -- what was there before
/// becomes `EFI/atomos/previous.efi`, by its clusters, and the one that was
/// that given back.
fn committed(
    esp: &mut Shared<'_>,
    files: &Files<'_>,
) -> Result<(), atomos_init::esp::shared::Error> {
    esp.renamed(STAGED_SETTINGS, super::SETTINGS_ON_THE_ESP, None)?;
    if files.id.is_some() {
        esp.renamed(STAGED_ID, super::ID_ON_THE_ESP, None)?;
    }
    if let Some((at, _)) = &files.proof {
        esp.renamed(STAGED_PROOF, at, None)?;
    }
    esp.renamed(STAGED_UKI, files.uki.0, None)?;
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
fn fits(esp: (&dyn Medium, u64), plan: &Plan, files: &Files<'_>) -> Result<()> {
    let (medium, at) = esp;
    let bytes = plan.esp.1 * SECTOR;
    let volume = Shared::open(medium, at, bytes)?;
    let cluster = volume.cluster();
    let own = volume.clusters();
    let before = volume.in_use();
    // Room enough for every file twice, and the directories they need.
    let proof = files.proof.as_ref().map_or(0, |(_, proof)| proof.len());
    let written =
        ((files.uki.1.len() + files.loader.len()) * 2 + files.settings.len() + proof) as u64;
    let room = u32::try_from(written.div_ceil(cluster) + 64).unwrap_or(u32::MAX);
    let trial = Pretend::over(medium, at + bytes);
    let mut tried = Shared::with_room(&trial, at, bytes, room)?;
    staged(&mut tried, files)?;
    committed(&mut tried, files)?;
    let most = tried.most_in_use();
    if most > own {
        anyhow::bail!(
            "the EFI System Partition has {} free clusters of {cluster} bytes, and installing \
             takes {} more at its most -- each new file written whole before what it replaces is \
             given back, and what EFI/atomos/previous.efi held given back first: nothing has \
             been written. Make room on it, or install onto a disk of its own",
            own - before,
            most - before
        );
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
    firmware: Option<(&Efivars<'_>, &LoadOption, gpt::Guid)>,
) -> Result<Option<u16>> {
    let journals = (
        Journal::over(disk, spools.0),
        Journal::over(esp.0, spools.1),
    );
    let mut done: Vec<&str> = Vec::new();
    let result = (|| {
        let slot = |slot: usize| plan.beside.slots[slot].0 * SECTOR;
        journals.0.store(system.image, slot(0))?;
        journals.0.store(system.verity, slot(1))?;
        done.push("slot A's system and verity partition");
        slots_read_back(disk, plan, system)?;
        let bytes = plan.esp.1 * SECTOR;
        let mut volume = Shared::open(&journals.1, esp.1, bytes)?;
        staged(&mut volume, files)?;
        done.push("atomos's files on the ESP, under names of their own");
        let table = plan.found.with(&plan.partitions())?;
        // The backup first, on the disk, then the table at the front: cut
        // short before the front is whole, the front is the table as it was
        // and every reader takes it; cut short in it, the front fails its
        // checksum and every reader takes the backup, which holds the slots.
        journals
            .0
            .store(&table.back, (plan.sectors - BACK) * SECTOR)?;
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
        firmware
            .map(|(efivars, option, guid)| efivars.first(option, guid))
            .transpose()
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
    let mut failed = firmware.map_or_else(Vec::new, |(efivars, ..)| efivars.undo());
    for undone in [journals.1.undo(), journals.0.undo()] {
        if let Err(why) = undone {
            failed.push(atomos_journal::said(&why));
        }
    }
    if let Err(why) = settled(&journals) {
        failed.push(atomos_journal::said(why.as_ref()));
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
fn settled(journals: &(Journal<'_>, Journal<'_>)) -> Result<()> {
    journals
        .0
        .settled()
        .and_then(|()| journals.1.settled())
        .context("making sure it reached the disk")
}

/// What atomos finds of its own on the shared ESP: the machine's ID, which
/// is kept, and whether what the fallback path holds is atomos's -- a UKI
/// of an atomos before systemd-boot started it, or the systemd-boot an
/// earlier installation put there and under `EFI/atomos/`.
#[derive(Debug, Default)]
struct Ours {
    id: Option<Vec<u8>>,
    fallback: bool,
}

impl Ours {
    /// Looked for on the ESP at `esp` of `plan`.
    fn found(esp: (&dyn Medium, u64), plan: &Plan) -> Result<Self> {
        let volume = Shared::open(esp.0, esp.1, plan.esp.1 * SECTOR)?;
        let id = volume.file(super::ID_ON_THE_ESP)?;
        let loader = volume.file(LOADER_ON_THE_ESP)?;
        let fallback =
            disk::owns_the_fallback(volume.file(FALLBACK)?.as_deref(), loader.as_deref());
        Ok(Self { id, fallback })
    }
}

/// Slot A read back from `disk`: the system and its verity partition.
fn slots_read_back(disk: &dyn Medium, plan: &Plan, system: disk::System<'_>) -> Result<()> {
    for (bytes, slot) in [(system.image, 0), (system.verity, 1)] {
        let mut read = vec![0u8; bytes.len()];
        disk.load(&mut read, plan.beside.slots[slot].0 * SECTOR)?;
        if read != bytes {
            anyhow::bail!("slot A read back is not what was written");
        }
    }
    Ok(())
}

/// The table read back from `disk`: every entry it held before as it was,
/// and the four added.
fn table_read_back(disk: &dyn Medium, plan: &Plan) -> Result<()> {
    let mut front = vec![0u8; FRONT];
    disk.load(&mut front, 0)?;
    let now = gpt::read(&front)?.held();
    let added = plan.partitions();
    if now[..plan.held.len()] != plan.held[..] || now.len() != plan.held.len() + added.len() {
        anyhow::bail!("the partition table read back is not the one written");
    }
    Ok(())
}

/// The UKI and the boot loader of `files` read back from the ESP at `esp`.
fn esp_read_back(esp: (&dyn Medium, u64), plan: &Plan, files: &Files<'_>) -> Result<()> {
    let volume = Shared::open(esp.0, esp.1, plan.esp.1 * SECTOR)?;
    if volume.file(files.uki.0)?.as_deref() != Some(files.uki.1) {
        anyhow::bail!("the UKI read back from the ESP is not the one built");
    }
    if let Some((at, proof)) = &files.proof
        && volume.file(at)?.as_deref() != Some(*proof)
    {
        anyhow::bail!("the manifest read back from the ESP is not the one the build signed");
    }
    if volume.file(LOADER_ON_THE_ESP)?.as_deref() != Some(files.loader) {
        anyhow::bail!("the boot loader read back from the ESP is not the one built");
    }
    Ok(())
}

/// A configuration with a pool is installed on disks of its own: the pool's
/// members are whole partitions the machine creates it on (Q-370), and a
/// disk shared with another system has none to give.
fn poolless(config: &atomos_config::schema::Config, at: &Path) -> Result<()> {
    if let Some(pool) = config.pools.first() {
        anyhow::bail!(
            "the configuration declares the pool {}, whose members are disks of its own, and {} \
             holds another system: install the machine onto its pools' disks with --disk, or \
             beside the other system without a pool",
            pool.name.value,
            at.display()
        );
    }
    Ok(())
}

/// A disk that is a whole one of 512-byte sectors, as the table it holds is
/// read and written in them: for the device opened at `at`, what the kernel
/// says of it under `devices` by its `numbers`; a file has neither.
fn whole_disk(at: &Path, (major, minor): (u32, u32), devices: &Path) -> Result<()> {
    let sys = devices.join(format!("{major}:{minor}"));
    if sys.join("partition").exists() {
        anyhow::bail!(
            "{} is a partition, and an installation beside another system is onto the whole \
             disk that holds it: name the disk",
            at.display()
        );
    }
    let block = std::fs::read_to_string(sys.join("queue/logical_block_size"))
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(SECTOR);
    crate::write_image::sectors_fit(at, block)
}

/// The partitions the kernel knows of the disk of these `numbers` at `at`,
/// as `devices` names them, held to `plan`: refused where the ESP is
/// mounted, as `mounts` says -- what is written beneath a mounted filesystem
/// is what its driver writes over again -- or where one lies where the
/// slots go, a table the kernel has not read again. Another partition of
/// the disk may be mounted: nothing of it is written. The ESP's numbers,
/// where the kernel has a partition for it.
fn unmounted(
    at: &Path,
    ((major, minor), plan): ((u32, u32), &Plan),
    devices: &Path,
    mounts: &[atomos_mounts::Mount],
) -> Result<Option<String>> {
    let disk = devices.join(format!("{major}:{minor}"));
    let number = |entry: &std::fs::DirEntry, name: &str| {
        std::fs::read_to_string(entry.path().join(name))
            .ok()
            .and_then(|text| text.trim().parse::<u64>().ok())
    };
    let (first, last) = (
        plan.beside.slots[0].0,
        plan.beside.slots[3].0 + plan.beside.slots[3].1,
    );
    let mut numbers = Vec::new();
    for entry in std::fs::read_dir(disk).into_iter().flatten().flatten() {
        let (Some(start), Some(size)) = (number(&entry, "start"), number(&entry, "size")) else {
            continue;
        };
        if start < last && first < start + size {
            anyhow::bail!(
                "the kernel knows a partition, {}, from sector {start} where the slots go on \
                 {}, which the table no longer holds, and nothing has been written: let it read \
                 the table again -- start the machine again -- first",
                entry.file_name().display(),
                at.display()
            );
        }
        if start == plan.esp.0
            && let Ok(dev) = std::fs::read_to_string(entry.path().join("dev"))
        {
            numbers.push(dev.trim().to_owned());
        }
    }
    let mounted = crate::write_image::mounted(&numbers, mounts);
    if !mounted.is_empty() {
        anyhow::bail!(
            "the ESP of {} is mounted at {}, and nothing has been written: unmount it first, as \
             what is written beneath a mounted filesystem its driver writes over again",
            at.display(),
            mounted.join(", ")
        );
    }
    Ok(numbers.pop())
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
}

impl Plan {
    /// The plan for the disk `disk` of `bytes`: its table read and held to
    /// its backup, the ESP to share, the free stretch the slots go into.
    fn of(disk: &dyn Medium, bytes: u64) -> Result<Self> {
        let sectors = bytes / SECTOR;
        let mut front = vec![0u8; FRONT];
        disk.load(&mut front, 0)
            .context("reading its partition table")?;
        let found = gpt::read(&front)?;
        let mut back = vec![0u8; usize::try_from(BACK * SECTOR).unwrap_or(usize::MAX)];
        disk.load(&mut back, (sectors.saturating_sub(BACK)) * SECTOR)
            .context("reading the backup of its partition table")?;
        if found.backup() + 1 != sectors || !found.backed_by(&back) {
            anyhow::bail!(
                "its partition table's backup is not at its end or does not agree with it -- a \
                 disk copied onto a larger one, or a table half written -- and atomos edits only \
                 a table whose two copies agree: let a partitioning tool repair it first"
            );
        }
        let held = found.held();
        let esp = Kind::EfiSystem.guid();
        let present: Vec<Present> = held
            .iter()
            .map(|partition| Present {
                first: partition.first,
                sectors: partition.sectors,
                owner: if partition.kind == esp {
                    Owner::Esp
                } else {
                    Owner::Foreign
                },
            })
            .collect();
        let beside = disk::beside(&present, sectors)?;
        let shared = &held[beside.esp];
        Ok(Self {
            esp: (shared.first, shared.sectors),
            found,
            held,
            beside,
            sectors,
        })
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
    /// ESP ([`LoadOption::atomos`]).
    fn option(&self) -> LoadOption {
        let esp = &self.held[self.beside.esp];
        LoadOption::atomos(HardDrive::of_a_gpt(
            esp.number,
            esp.guid,
            esp.first,
            esp.sectors,
        ))
    }

    /// What will be written, said before anything is: the boot entry with
    /// it, where `starting` has one, and Secure Boot, where it was asked.
    fn said(
        &self,
        at: &Path,
        (ours, starting): (&Ours, &Starting),
        (version, proven): (&str, bool),
    ) -> Summary {
        let mut summary = Summary::new(format!("To be written on {}", at.display()));
        let (first, last) = (
            self.beside.slots[0].0,
            self.beside.slots[3].0 + self.beside.slots[3].1,
        );
        summary.row([
            "Slots".to_owned(),
            format!(
                "system A, verity A, system B, verity B: {} in free space, from {} MiB to {} MiB",
                atomos_output::size((last - first) * SECTOR),
                mebibyte(first),
                mebibyte(last)
            ),
        ]);
        let (image, proof) = (disk::boot_image(version), disk::boot_manifest(version));
        let mut written = vec!["EFI/atomos/atomos.efi (systemd-boot)", &image];
        if proven {
            written.push(&proof);
        }
        written.push("settings.yml");
        if ours.id.is_none() {
            written.push("machine.id");
        }
        if ours.fallback {
            written.push(
                "EFI/BOOT/BOOTX64.EFI (systemd-boot), the one before kept as \
                 EFI/atomos/previous.efi",
            );
        }
        summary.row([
            "ESP".to_owned(),
            format!(
                "shared, at {} MiB: {}",
                mebibyte(self.esp.0),
                written.join(", ")
            ),
        ]);
        match &starting.entry {
            Some(Entry::Here(option, _, why)) => summary.row([
                "Boot entry".to_owned(),
                format!(
                    "{option}, first in this machine's boot order -- {why}: the fallback path is \
                     another system's"
                ),
            ]),
            Some(Entry::Elsewhere(option, why)) => summary.row([
                "Boot entry".to_owned(),
                format!(
                    "none written -- {why}: the firmware the disk starts on needs {option} first \
                     in its boot order"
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
                    "{}, {} at {} MiB",
                    if other.name.is_empty() {
                        "a partition with no name"
                    } else {
                        &other.name
                    },
                    atomos_output::size(other.sectors * SECTOR),
                    mebibyte(other.first)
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
             machine's boot order: the fallback path is another system's and stays as it was",
            atomos_image::boot_order::entry(number)
        ),
        (Some(Entry::Elsewhere(option, why)), _) => format!(
            "EFI/atomos/atomos.efi, systemd-boot, once the firmware the disk starts on has the \
             boot entry {option} first in its boot order -- none was written: {why}. The \
             fallback path is another system's and stays as it was"
        ),
        // `written` returns the number wherever it was handed the firmware
        // to write into: an entry for here without one is never asked.
        (None | Some(Entry::Here(..)), _) => "EFI/BOOT/BOOTX64.EFI, the fallback path atomos \
                                              owns: systemd-boot; what was there before is \
                                              EFI/atomos/previous.efi"
            .to_owned(),
    };
    summary.row(["Starts from".to_owned(), started]);
    summary
}

/// The mebibyte sector `sector` is in, as a size is said.
fn mebibyte(sector: u64) -> u64 {
    (sector * SECTOR) >> 20
}

#[cfg(test)]
pub(crate) mod tests {
    use std::fs::File;
    use std::os::unix::fs::FileExt as _;
    use std::path::{Path, PathBuf};

    use atomos_image::gpt::{self, Guid, Kind, Partition, Table};
    use atomos_image::uki::{Section, open};
    use atomos_init::esp::medium::Medium;
    use atomos_init::esp::shared::Shared;
    use atomos_output::Output;

    use super::{
        Entry, Files, Ours, Plan, Starting, esp_device, esp_read_back, finished, held, installed,
        prepared, slots_read_back, table_read_back, told, unmounted, whole_disk, written,
    };
    use crate::slot::tests::{a_uki_of, stub};
    use crate::{Where, reading};

    /// The ESP's first sector and size: a gibibyte, a mebibyte in.
    const ESP: (u64, u64) = (2048, 2_097_152);

    /// The other system's partition: a mebibyte after the ESP.
    const THEIRS: (u64, u64) = (2_099_200, 2048);

    /// The disk: room after the other system's partition for the slots, and
    /// a little more.
    const SECTORS: u64 = 2_101_248 + 34_603_008 + 4096;

    /// A project of the machine `laptop`, its configuration `configured`,
    /// its settings naming it, in `at`.
    fn laptop(at: &Path, configured: &str) -> (reading::Place, PathBuf) {
        std::fs::write(
            at.join("atomos.project.yaml"),
            "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nmachines:\n  \
             - name: laptop\n    instances: one\n",
        )
        .expect("a project");
        std::fs::write(at.join("laptop.atomos.yaml"), configured).expect("a machine");
        atomos_config::recommended::write(at).expect("its choices written");
        let settings = at.join("laptop.settings.yaml");
        std::fs::write(&settings, "hostname: laptop\n").expect("settings");
        let [place] = reading::places(Some(&at.join("laptop.atomos.yaml")))
            .expect("a machine")
            .try_into()
            .expect("one");
        (place, settings)
    }

    /// The other system's partition's bytes.
    fn theirs() -> Vec<u8> {
        (0..THEIRS.1 * 512)
            .map(|byte| u8::try_from(byte % 251).expect("small"))
            .collect()
    }

    /// A disk at `at` that holds another system: an ESP of a gibibyte with
    /// `files` on it, a partition of the other system's named `name`, and
    /// free space after it.
    pub(crate) fn a_disk_beside_another_system(
        at: &Path,
        files: &[atomos_image::fat::File<'_>],
        name: &str,
    ) {
        let file = File::create(at).expect("made");
        file.set_len(SECTORS * 512).expect("sized");
        let table = gpt::write(&Table {
            guid: Guid::from_bytes([9; 16]),
            sectors: SECTORS,
            partitions: vec![
                Partition {
                    kind: Kind::EfiSystem,
                    guid: Guid::from_bytes([1; 16]),
                    first: ESP.0,
                    sectors: ESP.1,
                    name: "EFI system partition".to_owned(),
                },
                Partition {
                    kind: Kind::PoolMember,
                    guid: Guid::from_bytes([2; 16]),
                    first: THEIRS.0,
                    sectors: THEIRS.1,
                    name: name.to_owned(),
                },
            ],
        })
        .expect("a table");
        file.write_all_at(&table.front, 0).expect("written");
        file.write_all_at(&table.back, (SECTORS - 33) * 512)
            .expect("written");
        let volume = atomos_image::fat::write(files, u32::try_from(ESP.1).expect("small"))
            .expect("a volume");
        for piece in &volume.pieces {
            file.write_all_at(&piece.bytes, ESP.0 * 512 + piece.at)
                .expect("written");
        }
        file.write_all_at(&theirs(), THEIRS.0 * 512)
            .expect("written");
    }

    /// A build's UKI at `directory/laptop.efi`, and its system beside it,
    /// with its boot loader and the record naming its version: the UKI's
    /// bytes, the system image's and its verity partition's.
    fn built(directory: &Path) -> (PathBuf, Vec<u8>, Vec<u8>, atomos_image::verity::Written) {
        let image = vec![7; 3 * atomos_image::verity::BLOCK];
        let written = atomos_image::verity::write(&image, [1; 32], [2; 16]).expect("held");
        let uki = a_uki_of(Section::Cmdline, &written.verity.cmdline());
        let path = directory.join("laptop.efi");
        std::fs::write(&path, &uki).expect("written");
        std::fs::write(directory.join("laptop.root.raw"), &image).expect("written");
        std::fs::write(directory.join("laptop.root-verity.raw"), &written.partition)
            .expect("written");
        crate::slot::tests::booted_beside(directory, "laptop", (&uki, &written.verity));
        (path, uki, image, written)
    }

    /// [`built`], its UKI as large as the laptop's at a hundredth: 8.34 MB,
    /// 2037 clusters of 4 KiB.
    fn built_as_the_laptop_s(
        directory: &Path,
    ) -> (PathBuf, Vec<u8>, Vec<u8>, atomos_image::verity::Written) {
        let (path, mut uki, image, written) = built(directory);
        uki.resize(8_340_000, 0x33);
        std::fs::write(&path, &uki).expect("written");
        (path, uki, image, written)
    }

    /// What `atomos install --beside` is asked, with `settings`.
    fn asked(settings: &PathBuf) -> Where<'_> {
        Where {
            settings: Some(settings),
            ..Where::default()
        }
    }

    /// The ESP of the disk `file` after an installation beside another
    /// system: atomos's files under its own directories, the UKI `uki`
    /// under its version, and the other system's fallback, `windows`, as it
    /// was.
    fn atomos_s_files_and_no_others(file: &File, uki: Vec<u8>, windows: Vec<u8>) {
        let esp = Shared::open(file, ESP.0 * 512, ESP.1 * 512).expect("FAT32");
        let read = |path: &str| esp.file(path).expect("read");
        assert_eq!(
            read("EFI/ATOMOS/ATOMOS.EFI"),
            Some(b"MZ, systemd-boot".to_vec())
        );
        assert_eq!(read("EFI/Linux/atomos_20261209T0130Z.efi"), Some(uki));
        assert_eq!(
            read("EFI/ATOMOS/SETTINGS.YML"),
            Some(b"hostname: laptop\n".to_vec())
        );
        assert_eq!(read("EFI/ATOMOS/MACHINE.ID").expect("made").len(), 33);
        assert_eq!(
            read("EFI/BOOT/BOOTX64.EFI"),
            Some(windows),
            "not atomos's to write"
        );
        assert_eq!(read("EFI/ATOMOS/PREVIOUS.EFI"), None);
    }

    #[test]
    fn a_machine_that_takes_updates_is_installed_beside_with_the_manifest_its_build_signed() {
        // Decision 0078: the build's manifest copied beside the UKI on the
        // shared ESP, held to the UKI first; none there, refused before a
        // byte is written.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let key = atomos_vault::administrator::PrivateKey::generate().expect("a key");
        let nick = atomos_vault::administrator::Administrator {
            name: "nick".to_owned(),
            key: key.public().expect("public"),
            created: "2026-12-01".parse().expect("a day"),
            expires: "2027-12-01".parse().expect("a day"),
        };
        let signature = nick
            .admitted_by(
                &key,
                &atomos_vault::administrator::Appointment::owner("nick@example.org"),
            )
            .expect("signed")
            .to_string()
            .lines()
            .fold(String::new(), |text, line| text + "        " + line + "\n");
        std::fs::write(
            at.join("atomos.project.yaml"),
            format!(
                "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nmachines:\n  \
                 - name: laptop\n    instances: one\nadministrators:\n  - name: nick\n    mail: \
                 nick@example.org\n    key: {}\n    created: 2026-12-01\n    expires: 2027-12-01\n    \
                 rights:\n      - right: full\n    admitted:\n      by: nick\n      signature: \
                 |\n{signature}",
                nick.key
            ),
        )
        .expect("a project");
        std::fs::write(
            at.join("laptop.atomos.yaml"),
            "users:\n  - name: nick\n    service: false\n",
        )
        .expect("a machine");
        atomos_config::recommended::write(at).expect("its choices written");
        let settings = at.join("laptop.settings.yaml");
        std::fs::write(&settings, "hostname: laptop\n").expect("settings");
        let [place] = reading::places(Some(&at.join("laptop.atomos.yaml")))
            .expect("a machine")
            .try_into()
            .expect("one");
        let disk = at.join("disk.raw");
        a_disk_beside_another_system(&disk, &[], "Basic data partition");
        let (uki_at, uki, image, written) = built(at);
        let ready =
            prepared(&place, &asked(&settings), &disk, (true, &no_firmware())).expect("prepared");
        let refused = finished(ready, &uki_at, (true, at), &Output::new(false))
            .expect_err("no manifest beside the build");
        assert!(
            atomos_journal::said(refused.as_ref()).starts_with(&format!(
                "reading {}, the manifest that proves the version",
                at.join("laptop.update-manifest").display()
            )),
            "{}",
            atomos_journal::said(refused.as_ref())
        );
        let held = |bytes: &[u8]| atomos_update::manifest::Held {
            bytes: bytes.len() as u64,
            sha256: atomos_cryptography::digest::sha256(bytes),
        };
        let signed = atomos_update::proof::of_a_build(
            ("office", "laptop"),
            "20261209T0130Z",
            written.verity.root,
            (
                [held(&image), held(&written.partition), held(&uki)],
                atomos_hardware::requirements::Requirements::default(),
            ),
            &atomos_update::manifest::Declared::administrators(vec![nick.clone()]),
            "2026-12-14".parse().expect("a day"),
        )
        .signed(&key)
        .expect("signed");
        std::fs::write(at.join("laptop.update-manifest"), &signed).expect("written");
        let ready =
            prepared(&place, &asked(&settings), &disk, (true, &no_firmware())).expect("prepared");
        finished(ready, &uki_at, (true, at), &Output::new(false)).expect("installed");
        let file = File::open(&disk).expect("opened");
        let esp = Shared::open(&file, ESP.0 * 512, ESP.1 * 512).expect("FAT32");
        assert_eq!(
            esp.file("EFI/Linux/atomos_20261209T0130Z.manifest")
                .expect("read"),
            Some(signed.into_bytes())
        );
        assert_eq!(
            esp.file("EFI/Linux/atomos_20261209T0130Z.efi")
                .expect("read"),
            Some(uki)
        );
    }

    /// This machine as a test that installs onto a file stands for it: UEFI
    /// did not start it, its root is on no disk, and the disk is for no
    /// other machine.
    pub(crate) fn no_firmware() -> super::Machine {
        super::Machine {
            firmware: super::Firmware::Absent,
            root: None,
            another: false,
        }
    }

    /// What an installation onto [`a_disk_beside_another_system`] at `disk`
    /// says it will write, its boot entry said as `entry` and Secure Boot as
    /// `secure_boot`, where it was asked.
    fn to_be_written(
        disk: &Path,
        entry: &str,
        secure_boot: Option<&str>,
    ) -> atomos_output::Summary {
        let mut said = atomos_output::Summary::new(format!("To be written on {}", disk.display()));
        said.row([
            "Slots",
            "system A, verity A, system B, verity B: 16.5 GiB in free space, from 1026 MiB to \
             17922 MiB",
        ])
        .row([
            "ESP",
            "shared, at 1 MiB: EFI/atomos/atomos.efi (systemd-boot), \
             EFI/Linux/atomos_20261209T0130Z.efi, settings.yml, machine.id",
        ])
        .row(["Boot entry", entry]);
        if let Some(secure_boot) = secure_boot {
            said.row(["Secure Boot", secure_boot]);
        }
        said.row(["Untouched", "Basic data partition, 1.0 MiB at 1025 MiB"]);
        said
    }

    #[test]
    fn beside_another_system_the_slots_go_into_free_space_and_nothing_of_its_is_touched() {
        // Decision 0061, M8.15: the ESP shared, atomos's files on it alone,
        // the slots in free space, the other system's partition and entry
        // byte for byte as they were.
        let directory = tempfile::tempdir().expect("a directory");
        let (place, settings) = laptop(
            directory.path(),
            "users:\n  - name: nick\n    service: false\n",
        );
        let disk = directory.path().join("disk.raw");
        let windows = b"the other system's boot manager".to_vec();
        a_disk_beside_another_system(
            &disk,
            &[atomos_image::fat::File {
                path: "EFI/BOOT/BOOTX64.EFI",
                contents: &windows,
            }],
            "Basic data partition",
        );
        let mut before = vec![0u8; 34 * 512];
        File::open(&disk)
            .expect("opened")
            .read_exact_at(&mut before, 0)
            .expect("read");
        let (uki_at, uki, image, written) = built(directory.path());
        let ready =
            prepared(&place, &asked(&settings), &disk, (true, &no_firmware())).expect("prepared");
        let plan_said = ready.plan.said(
            &disk,
            (&ready.ours, &ready.starting),
            ("20261209T0130Z", false),
        );
        finished(
            ready,
            &uki_at,
            (true, directory.path()),
            &Output::new(false),
        )
        .expect("installed");

        let file = File::open(&disk).expect("opened");
        let mut theirs_now = vec![0u8; theirs().len()];
        file.read_exact_at(&mut theirs_now, THEIRS.0 * 512)
            .expect("read");
        assert_eq!(
            theirs_now,
            theirs(),
            "the other system's partition as it was"
        );
        let mut front = vec![0u8; 34 * 512];
        file.read_exact_at(&mut front, 0).expect("read");
        assert_eq!(front[..512], before[..512], "the protective MBR as it was");
        assert_eq!(
            front[1024..1280],
            before[1024..1280],
            "both entries as they were"
        );
        let held = gpt::read(&front).expect("a table").held();
        let names: Vec<&str> = held.iter().map(|held| held.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "EFI system partition",
                "Basic data partition",
                "atomos-a",
                "atomos-a-verity",
                "atomos-b",
                "atomos-b-verity"
            ]
        );
        assert_eq!(
            held[2].guid,
            atomos_image::disk::slot_partitions(
                gpt::read(&front).expect("a table").guid(),
                [(1, 1); 4]
            )[0]
            .guid,
            "identified by the disk's own and its name"
        );
        assert_eq!(held[2].first, 2_101_248, "on the first free mebibyte");
        let mut slot = vec![0u8; image.len()];
        file.read_exact_at(&mut slot, held[2].first * 512)
            .expect("read");
        assert_eq!(slot, image);
        // Its verity partition, whose top block the slot is found by.
        let mut verity = vec![0u8; written.partition.len()];
        file.read_exact_at(&mut verity, held[3].first * 512)
            .expect("read");
        assert!(verity == written.partition, "slot A's verity partition");
        atomos_s_files_and_no_others(&file, uki, windows);
        let said = to_be_written(
            &disk,
            "none written -- the disk is a file, which the firmware of the machine it is put in \
             starts, never this one's: the firmware the disk starts on needs \"atomos\" \
             HD(1,GPT,01010101-0101-4101-8101-010101010101,0x800,0x200000)/\
             File(\\EFI\\atomos\\atomos.efi) first in its boot order",
            None,
        );
        assert_eq!(plan_said, said);

        // Read back against what was not written, it says so.
        let plan = Plan::of(&file, SECTORS * 512).err();
        assert!(
            plan.is_some_and(|error| error.to_string().contains("slots need")),
            "no room left for another pair"
        );
    }

    #[test]
    fn atomos_s_own_uki_at_the_fallback_path_is_kept_as_previous_and_its_machine_id_stays() {
        let directory = tempfile::tempdir().expect("a directory");
        let (place, settings) = laptop(
            directory.path(),
            "users:\n  - name: nick\n    service: false\n",
        );
        let disk = directory.path().join("disk.raw");
        let earlier = a_uki_of(Section::Claims, "[]");
        a_disk_beside_another_system(
            &disk,
            &[
                atomos_image::fat::File {
                    path: "EFI/BOOT/BOOTX64.EFI",
                    contents: &earlier,
                },
                atomos_image::fat::File {
                    path: "EFI/ATOMOS/MACHINE.ID",
                    contents: b"0123456789abcdef0123456789abcdef\n",
                },
            ],
            "",
        );
        let (uki_at, uki, _, _) = built(directory.path());
        let ready =
            prepared(&place, &asked(&settings), &disk, (true, &no_firmware())).expect("prepared");
        let ours = super::Ours::found((&ready.file, ESP.0 * 512), &ready.plan).expect("found");
        let said = ready.plan.said(
            &disk,
            (&ours, &Starting::default()),
            ("20261209T0130Z", true),
        );
        // The manifest that proves the version, for a machine that takes
        // updates, named among the files (decision 0078); none otherwise.
        assert!(
            format!("{said:?}").contains(
                "EFI/Linux/atomos_20261209T0130Z.efi, \
                 EFI/Linux/atomos_20261209T0130Z.manifest, settings.yml"
            ),
            "{said:?}"
        );
        assert!(
            !format!(
                "{:?}",
                ready.plan.said(
                    &disk,
                    (&ours, &Starting::default()),
                    ("20261209T0130Z", false)
                )
            )
            .contains(".manifest"),
        );
        assert!(
            format!("{said:?}").contains("a partition with no name, 1.0 MiB at 1025 MiB"),
            "{said:?}"
        );
        assert!(
            format!("{said:?}")
                .contains("EFI/BOOT/BOOTX64.EFI (systemd-boot), the one before kept as"),
            "{said:?}"
        );
        let mut expected = atomos_output::Summary::new("Installed");
        expected
            .row(["Machine", "laptop"])
            .row(["Disk", &disk.display().to_string()])
            .row(["Machine ID", "kept, as the ESP held it"])
            .row([
                "Starts from",
                "EFI/BOOT/BOOTX64.EFI, the fallback path atomos owns: systemd-boot; what was \
                 there before is EFI/atomos/previous.efi",
            ]);
        assert_eq!(installed("laptop", (&ours, None, None), &disk), expected);
        let spools = directory.path().join("spools");
        finished(ready, &uki_at, (true, &spools), &Output::new(false)).expect("installed");
        let file = File::open(&disk).expect("opened");
        let esp = Shared::open(&file, ESP.0 * 512, ESP.1 * 512).expect("FAT32");
        let read = |path: &str| esp.file(path).expect("read");
        assert_eq!(
            read("EFI/BOOT/BOOTX64.EFI"),
            Some(b"MZ, systemd-boot".to_vec())
        );
        assert_eq!(read("EFI/Linux/atomos_20261209T0130Z.efi"), Some(uki));
        assert_eq!(read("EFI/ATOMOS/PREVIOUS.EFI"), Some(earlier));
        assert_eq!(
            read("EFI/ATOMOS/MACHINE.ID"),
            Some(b"0123456789abcdef0123456789abcdef\n".to_vec())
        );
    }

    #[test]
    fn a_fallback_path_holding_the_boot_loader_atomos_put_beside_it_is_atomos_s() {
        // An earlier installation's systemd-boot, at the fallback path and
        // under atomos's own directory; and another system's, which is not.
        let directory = tempfile::tempdir().expect("a directory");
        let disk = directory.path().join("disk.raw");
        for (under_atomos, ours) in [(&b"MZ, systemd-boot"[..], true), (b"MZ, other", false)] {
            a_disk_beside_another_system(
                &disk,
                &[
                    atomos_image::fat::File {
                        path: "EFI/BOOT/BOOTX64.EFI",
                        contents: b"MZ, systemd-boot",
                    },
                    atomos_image::fat::File {
                        path: "EFI/ATOMOS/ATOMOS.EFI",
                        contents: under_atomos,
                    },
                ],
                "",
            );
            let file = File::open(&disk).expect("opened");
            let plan = Plan::of(&file, SECTORS * 512).expect("a plan");
            let found = super::Ours::found((&file, ESP.0 * 512), &plan).expect("found");
            assert_eq!(found.fallback, ours, "{under_atomos:?}");
            std::fs::remove_file(&disk).expect("removed");
        }
    }

    #[test]
    fn what_was_written_is_read_back_and_anything_else_is_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let disk = directory.path().join("disk.raw");
        a_disk_beside_another_system(&disk, &[], "Basic data partition");
        let (_, uki, image, written_system) = built(directory.path());
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&disk)
            .expect("opened");
        let plan = Plan::of(&file, SECTORS * 512).expect("a plan");
        let system = atomos_image::disk::System {
            image: &image,
            verity: &written_system.partition,
            held: written_system.verity,
            version: "20261209T0130Z",
            loader: b"MZ, systemd-boot",
            proof: None,
        };
        let table = table_read_back(&file, &plan).expect_err("nothing added yet");
        assert!(
            table.to_string().contains("partition table read back"),
            "{}",
            atomos_journal::said(table.as_ref())
        );
        let slot = slots_read_back(&file, &plan, system).expect_err("nothing written yet");
        assert!(
            slot.to_string().contains("slot A read back"),
            "{}",
            atomos_journal::said(slot.as_ref())
        );
        let image_at = atomos_image::disk::boot_image(system.version);
        let proof_at = atomos_image::disk::boot_manifest(system.version);
        let files = Files {
            uki: (&image_at, &uki),
            proof: Some((proof_at.clone(), b"atomos-update 1\n")),
            loader: system.loader,
            settings: b"",
            id: Some("0123\n"),
            fallback: false,
        };
        let esp = (&file as &dyn Medium, ESP.0 * 512);
        written(
            &file,
            esp,
            (&plan, system),
            &files,
            spools(directory.path()),
            None,
        )
        .expect("written");
        table_read_back(&file, &plan).expect("read back");
        slots_read_back(&file, &plan, system).expect("read back");
        esp_read_back(esp, &plan, &files).expect("read back");
        let another = Files {
            uki: (&image_at, b"another"),
            proof: files.proof.clone(),
            ..files
        };
        let other = esp_read_back(esp, &plan, &another).expect_err("another UKI");
        assert!(
            other.to_string().contains("UKI read back"),
            "{}",
            atomos_journal::said(other.as_ref())
        );
        let another = Files {
            loader: b"another",
            proof: files.proof.clone(),
            ..files
        };
        let other = esp_read_back(esp, &plan, &another).expect_err("another loader");
        assert!(
            other.to_string().contains("boot loader read back"),
            "{}",
            atomos_journal::said(other.as_ref())
        );
        // The manifest that proves the version, beside the UKI (decision
        // 0078): read back as the build signed it, and another refused.
        let another = Files {
            proof: Some((proof_at, b"another")),
            ..files
        };
        let other = esp_read_back(esp, &plan, &another).expect_err("another manifest");
        assert_eq!(
            other.to_string(),
            "the manifest read back from the ESP is not the one the build signed"
        );
    }

    /// Two files for what is written over, in `directory`.
    fn spools(directory: &Path) -> (File, File) {
        (
            super::spooled(directory).expect("a spool"),
            super::spooled(directory).expect("a spool"),
        )
    }

    /// The ESP of the laptop QA installed on, its first sector and size: two
    /// gibibytes, a mebibyte in.
    const LAPTOP_ESP: (u64, u64) = (2048, 4_194_304);

    /// Its disk: the ESP, a partition of another system's after it, and room
    /// for the slots after that.
    const LAPTOP: u64 = 4_196_352 + 2048 + 34_603_008 + 4096;

    /// A disk shaped like the laptop's, at a hundredth of its files' sizes:
    /// an ESP of two gibibytes holding atomos's earlier UKI at the fallback
    /// path, 8.34 MB, and the one before it as `EFI/atomos/previous.efi`,
    /// 7.97 MB, every other cluster taken but `left` -- as the laptop's ESP
    /// was, 114,309 free of 4 KiB with UKIs of 834 and 797 MB. The UKI at
    /// the fallback path.
    fn a_laptop_s_disk(at: &Path, left: u32) -> Vec<u8> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(at)
            .expect("made");
        file.set_len(LAPTOP * 512).expect("sized");
        let table = gpt::write(&Table {
            guid: Guid::from_bytes([9; 16]),
            sectors: LAPTOP,
            partitions: vec![
                Partition {
                    kind: Kind::EfiSystem,
                    guid: Guid::from_bytes([1; 16]),
                    first: LAPTOP_ESP.0,
                    sectors: LAPTOP_ESP.1,
                    name: "ESP".to_owned(),
                },
                Partition {
                    kind: Kind::PoolMember,
                    guid: Guid::from_bytes([2; 16]),
                    first: 4_196_352,
                    sectors: 2048,
                    name: "atomos-work".to_owned(),
                },
            ],
        })
        .expect("a table");
        file.write_all_at(&table.front, 0).expect("written");
        file.write_all_at(&table.back, (LAPTOP - 33) * 512)
            .expect("written");
        let mut fallback = a_uki_of(Section::Claims, "[]");
        fallback.resize(8_340_000, 0x11);
        let previous = vec![0x22; 7_970_000];
        let volume = atomos_image::fat::write(
            &[
                atomos_image::fat::File {
                    path: "EFI/BOOT/BOOTX64.EFI",
                    contents: &fallback,
                },
                atomos_image::fat::File {
                    path: "EFI/ATOMOS/PREVIOUS.EFI",
                    contents: &previous,
                },
            ],
            u32::try_from(LAPTOP_ESP.1).expect("small"),
        )
        .expect("a volume");
        for piece in &volume.pieces {
            file.write_all_at(&piece.bytes, LAPTOP_ESP.0 * 512 + piece.at)
                .expect("written");
        }
        // Every free cluster but `left` taken, as files the ESP holds would
        // take them: marked bad, which no writer takes either.
        let at = LAPTOP_ESP.0 * 512;
        let mut boot = [0u8; 512];
        file.read_exact_at(&mut boot, at).expect("read");
        let word = |from: usize| {
            u32::from_le_bytes([boot[from], boot[from + 1], boot[from + 2], boot[from + 3]])
        };
        let reserved = u64::from(u16::from_le_bytes([boot[14], boot[15]])) * 512;
        let length = u64::from(word(36)) * 512;
        let mut entries = vec![0u8; usize::try_from(length).expect("small")];
        file.read_exact_at(&mut entries, at + reserved)
            .expect("read");
        let volume = Shared::open(&file, at, LAPTOP_ESP.1 * 512).expect("FAT32");
        let mut free = volume.clusters() - volume.in_use();
        for number in 2..volume.clusters() + 2 {
            let entry = &mut entries[number as usize * 4..number as usize * 4 + 4];
            if free > left && entry == [0; 4] {
                entry.copy_from_slice(&0x0FFF_FFF7u32.to_le_bytes());
                free -= 1;
            }
        }
        for copy in 0..u64::from(boot[16]) {
            file.write_all_at(&entries, at + reserved + copy * length)
                .expect("written");
        }
        fallback
    }

    /// What a disk holds, by where: the SHA-256 of every block that is not
    /// all noughts, with where it is -- a hole and a block of noughts the
    /// same, as both read the same.
    fn fingerprint(disk: &Path) -> [u8; 32] {
        use rustix::fs::SeekFrom;
        let file = File::open(disk).expect("opened");
        let end = file.metadata().expect("its size").len();
        let mut hash = atomos_cryptography::digest::Sha256::new();
        let mut at = 0;
        while let Ok(data) = rustix::fs::seek(&file, SeekFrom::Data(at)) {
            let hole = rustix::fs::seek(&file, SeekFrom::Hole(data)).expect("a hole after");
            let mut block = vec![0u8; 1 << 20];
            let mut from = data;
            while from < hole {
                let length = (hole - from).min(1 << 20);
                let block = &mut block[..usize::try_from(length).expect("small")];
                file.read_exact_at(block, from).expect("read");
                for (index, piece) in block.chunks(4096).enumerate() {
                    if piece.iter().any(|byte| *byte != 0) {
                        hash.update(&(from + index as u64 * 4096).to_le_bytes());
                        hash.update(piece);
                    }
                }
                from += length;
            }
            at = hole;
            if at >= end {
                break;
            }
        }
        hash.finish()
    }

    #[test]
    fn on_the_laptop_s_esp_the_previous_uki_given_back_makes_the_room_and_it_installs() {
        // QA's laptop: an ESP whose free clusters would not hold the new
        // UKI, which the previous one's are given back for first. Put in
        // place by its clusters, the UKI before takes no new room.
        let directory = tempfile::tempdir().expect("a directory");
        let (place, settings) = laptop(
            directory.path(),
            "users:\n  - name: nick\n    service: false\n",
        );
        let disk = directory.path().join("disk.raw");
        let earlier = a_laptop_s_disk(&disk, 1143);
        let (uki_at, uki, _, _) = built_as_the_laptop_s(directory.path());
        let ready =
            prepared(&place, &asked(&settings), &disk, (true, &no_firmware())).expect("prepared");
        assert_eq!(ready.plan.esp, LAPTOP_ESP);
        let file = File::open(&disk).expect("opened");
        let before = Shared::open(&file, LAPTOP_ESP.0 * 512, LAPTOP_ESP.1 * 512).expect("FAT32");
        assert_eq!(before.clusters() - before.in_use(), 1143);
        assert!(uki.len() as u64 / 4096 > 1143, "the new UKI would not fit");
        let spools = directory.path().join("spools");
        finished(ready, &uki_at, (true, &spools), &Output::new(false)).expect("installed");
        assert_eq!(
            std::fs::read_dir(&spools).expect("there").count(),
            0,
            "what was written over goes with the run"
        );
        let esp = Shared::open(&file, LAPTOP_ESP.0 * 512, LAPTOP_ESP.1 * 512).expect("FAT32");
        let read = |path: &str| esp.file(path).expect("read");
        let loader = b"MZ, systemd-boot".to_vec();
        assert_eq!(read("EFI/BOOT/BOOTX64.EFI"), Some(loader.clone()));
        assert_eq!(read("EFI/ATOMOS/ATOMOS.EFI"), Some(loader));
        assert_eq!(read("EFI/Linux/atomos_20261209T0130Z.efi"), Some(uki));
        assert_eq!(read("EFI/ATOMOS/PREVIOUS.EFI"), Some(earlier));
        for staged in [
            "EFI/Linux/UKI.NEW",
            "EFI/ATOMOS/ATOMOS.NEW",
            "EFI/BOOT/BOOTX64.NEW",
            "EFI/ATOMOS/SETTINGS.NEW",
            "EFI/ATOMOS/MACHINE.NEW",
        ] {
            assert_eq!(read(staged), None, "{staged}");
        }
        // The previous one's 1946 clusters given back; the UKI's 2037 and
        // the four other new files' taken, and EFI/Linux's.
        assert_eq!(esp.clusters() - esp.in_use(), 1143 + 1946 - 2037 - 5);
    }

    /// The laptop's ESP on `disk` taken out on its own into `to`, as its
    /// partition's device reads, its holes kept.
    fn taken_out(disk: &Path, to: &Path) {
        let (from, out) = (
            File::open(disk).expect("opened"),
            File::create(to).expect("made"),
        );
        out.set_len(LAPTOP_ESP.1 * 512).expect("sized");
        let mut block = vec![0u8; 1 << 20];
        for index in 0..LAPTOP_ESP.1 * 512 / (1 << 20) {
            from.read_exact_at(&mut block, LAPTOP_ESP.0 * 512 + index * (1 << 20))
                .expect("read");
            if block.iter().any(|byte| *byte != 0) {
                out.write_all_at(&block, index * (1 << 20))
                    .expect("written");
            }
        }
    }

    #[test]
    fn where_the_esp_has_a_device_of_its_own_it_is_written_through_that_alone() {
        // The kernel's ESP partition, opened for this alone, stands in for
        // the whole disk's stretch of it: every byte of the ESP goes
        // through it, and none through the disk.
        let directory = tempfile::tempdir().expect("a directory");
        let (place, settings) = laptop(
            directory.path(),
            "users:\n  - name: nick\n    service: false\n",
        );
        let disk = directory.path().join("disk.raw");
        let earlier = a_laptop_s_disk(&disk, 1143);
        let partition = directory.path().join("esp.part");
        taken_out(&disk, &partition);
        let (uki_at, uki, _, _) = built(directory.path());
        let mut ready =
            prepared(&place, &asked(&settings), &disk, (true, &no_firmware())).expect("prepared");
        ready.esp = Some(
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&partition)
                .expect("opened"),
        );
        finished(
            ready,
            &uki_at,
            (true, directory.path()),
            &Output::new(false),
        )
        .expect("installed");
        let own = File::open(&partition).expect("opened");
        let through = Shared::open(&own, 0, LAPTOP_ESP.1 * 512).expect("FAT32");
        assert_eq!(
            through.file("EFI/BOOT/BOOTX64.EFI").expect("read"),
            Some(b"MZ, systemd-boot".to_vec())
        );
        assert_eq!(
            through
                .file("EFI/Linux/atomos_20261209T0130Z.efi")
                .expect("read"),
            Some(uki)
        );
        assert_eq!(
            through.file("EFI/ATOMOS/PREVIOUS.EFI").expect("read"),
            Some(earlier.clone())
        );
        let whole = File::open(&disk).expect("opened");
        let untouched =
            Shared::open(&whole, LAPTOP_ESP.0 * 512, LAPTOP_ESP.1 * 512).expect("FAT32");
        assert_eq!(
            untouched.file("EFI/BOOT/BOOTX64.EFI").expect("read"),
            Some(earlier)
        );
        assert_eq!(untouched.file("EFI/ATOMOS/ATOMOS.EFI").expect("read"), None);
        // What is written over is kept in a file of the directory's that has
        // no name; a directory that is not there has none.
        let missing = super::spooled(&directory.path().join("missing"))
            .expect_err("no directory")
            .to_string();
        assert!(missing.starts_with("making a file in"), "{missing}");
    }

    #[test]
    #[ignore = "an oracle: needs fsck.fat and mtools, and the mechanism stage runs it"]
    fn fsck_fat_finds_the_installed_esp_clean_and_mtools_reads_what_was_put() {
        // The laptop's ESP after an installation: fsck.fat finds nothing
        // wrong -- the information sector's free count and hint among it,
        // no lost cluster, no file on another's chain -- and mtools reads
        // atomos's files where the firmware looks.
        let directory = tempfile::tempdir().expect("a directory");
        let (place, settings) = laptop(
            directory.path(),
            "users:\n  - name: nick\n    service: false\n",
        );
        let disk = directory.path().join("disk.raw");
        let earlier = a_laptop_s_disk(&disk, 1143);
        // Labelled as mkfs.fat labels a volume it names nothing: atomos's
        // FAT writer names one in its boot sector alone, which fsck.fat
        // takes for a fault that is not the installation's.
        std::fs::OpenOptions::new()
            .write(true)
            .open(&disk)
            .and_then(|file| file.write_all_at(b"NO NAME    ", LAPTOP_ESP.0 * 512 + 71))
            .expect("labelled");
        let (uki_at, uki, _, _) = built(directory.path());
        let ready =
            prepared(&place, &asked(&settings), &disk, (true, &no_firmware())).expect("prepared");
        let spools = directory.path().join("spools");
        finished(ready, &uki_at, (true, &spools), &Output::new(false)).expect("installed");
        let esp = directory.path().join("esp.img");
        taken_out(&disk, &esp);
        let path = esp.to_string_lossy().into_owned();
        let ran = |program: &str, arguments: &[&str]| {
            let produced = std::process::Command::new(program)
                .args(arguments)
                .env("MTOOLS_SKIP_CHECK", "1")
                .output()
                .unwrap_or_else(|error| panic!("{program}: {}", atomos_journal::said(&error)));
            let said = format!(
                "{}{}",
                String::from_utf8_lossy(&produced.stdout),
                String::from_utf8_lossy(&produced.stderr)
            );
            assert!(produced.status.success(), "{program} {arguments:?}: {said}");
            (produced.stdout, said)
        };
        let (_, said) = ran("/usr/sbin/fsck.fat", &["-n", "-v", &path]);
        assert!(!said.contains("Free cluster summary"), "{said}");
        assert!(
            !said.contains("Reclaimed") && !said.contains("shared"),
            "{said}"
        );
        for loader in ["::/EFI/BOOT/BOOTX64.EFI", "::/EFI/atomos/atomos.efi"] {
            assert_eq!(ran("mtype", &["-i", &path, loader]).0, b"MZ, systemd-boot");
        }
        assert_eq!(
            ran(
                "mtype",
                &["-i", &path, "::/EFI/Linux/atomos_20261209T0130Z.efi"]
            )
            .0,
            uki
        );
        assert_eq!(
            ran("mtype", &["-i", &path, "::/EFI/atomos/previous.efi"]).0,
            earlier
        );
    }

    #[test]
    fn an_esp_too_small_even_so_is_refused_before_a_byte_is_written() {
        // Exact in clusters: the previous UKI's 1946 given back, the new
        // files take 96 more -- with 95 free refused, with 96 installed.
        for (left, fits) in [(95, false), (96, true)] {
            let directory = tempfile::tempdir().expect("a directory");
            let (place, settings) = laptop(
                directory.path(),
                "users:\n  - name: nick\n    service: false\n",
            );
            let disk = directory.path().join("disk.raw");
            a_laptop_s_disk(&disk, left);
            let (uki_at, ..) = built_as_the_laptop_s(directory.path());
            let before = fingerprint(&disk);
            let ready = prepared(&place, &asked(&settings), &disk, (true, &no_firmware()))
                .expect("prepared");
            let done = finished(
                ready,
                &uki_at,
                (true, directory.path()),
                &Output::new(false),
            );
            if fits {
                done.expect("installed");
                continue;
            }
            assert_eq!(
                done.expect_err("no room").to_string(),
                "the EFI System Partition has 95 free clusters of 4096 bytes, and installing \
                 takes 96 more at its most -- each new file written whole before what it \
                 replaces is given back, and what EFI/atomos/previous.efi held given back \
                 first: nothing has been written. Make room on it, or install onto a disk of \
                 its own"
            );
            assert_eq!(fingerprint(&disk), before, "not a byte written");
        }
    }

    /// A disk whose writes fail where `refused` counts them, from one --
    /// and only there.
    struct Failing<'f> {
        file: &'f File,
        writes: std::cell::Cell<usize>,
        refused: Vec<usize>,
        /// How many times it was settled, and the times that fail.
        settles: std::cell::Cell<usize>,
        unsettled: Vec<usize>,
    }

    impl Medium for Failing<'_> {
        fn load(&self, bytes: &mut [u8], at: u64) -> std::io::Result<()> {
            self.file.load(bytes, at)
        }

        fn store(&self, bytes: &[u8], at: u64) -> std::io::Result<()> {
            self.writes.set(self.writes.get() + 1);
            if self.refused.contains(&self.writes.get()) {
                return Err(std::io::Error::other("a write that failed"));
            }
            self.file.store(bytes, at)
        }

        fn settled(&self) -> std::io::Result<()> {
            self.settles.set(self.settles.get() + 1);
            if self.unsettled.contains(&self.settles.get()) {
                return Err(std::io::Error::other("a disk that did not settle"));
            }
            self.file.settled()
        }
    }

    #[test]
    fn no_boot_entry_is_written_before_the_disk_holds_what_it_starts() {
        // The last thing settled on the disk before the firmware is told
        // fails: the firmware is never written, and the disk put back.
        let directory = tempfile::tempdir().expect("a directory");
        let (_, uki, image, held) = built(directory.path());
        let system = atomos_image::disk::System {
            image: &image,
            verity: &held.partition,
            held: held.verity,
            version: "20261209T0130Z",
            loader: b"MZ, systemd-boot",
            proof: None,
        };
        let image_at = atomos_image::disk::boot_image(system.version);
        let files = Files {
            uki: (&image_at, &uki),
            proof: None,
            loader: system.loader,
            settings: b"hostname: laptop\n",
            id: Some("0123456789abcdef0123456789abcdef\n"),
            fallback: false,
        };
        let efivars = directory.path().join("efivars");
        std::fs::create_dir(&efivars).expect("made");
        variable_written(&efivars, "BootOrder", &[0, 0]);
        let firmware = super::Efivars::at(&efivars);
        let option = atomos_s_entry();
        // Once to count how often a whole run settles, once failing the last.
        let attempt = |name: &str, unsettled: Vec<usize>, told: bool| {
            let disk = directory.path().join(name);
            a_disk_beside_another_system(&disk, &[], "Basic data partition");
            let before = fingerprint(&disk);
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&disk)
                .expect("opened");
            let plan = Plan::of(&file, SECTORS * 512).expect("a plan");
            let failing = Failing {
                file: &file,
                writes: std::cell::Cell::new(0),
                refused: Vec::new(),
                settles: std::cell::Cell::new(0),
                unsettled,
            };
            let esp = (&failing as &dyn Medium, ESP.0 * 512);
            let result = written(
                &failing,
                esp,
                (&plan, system),
                &files,
                spools(directory.path()),
                told.then_some((&firmware, &option, plan.esp_guid())),
            );
            (result, failing.settles.get(), before, fingerprint(&disk))
        };
        let (installed, settles, ..) = attempt("counted.raw", Vec::new(), false);
        assert_eq!(installed.expect("installed"), None);
        let (failed, _, before, after) = attempt("unsettled.raw", vec![settles], true);
        let said = atomos_journal::said(failed.expect_err("unsettled").as_ref());
        assert!(
            said.contains("every byte written was put back as it was")
                && said.ends_with("making sure it reached the disk: a disk that did not settle"),
            "{said}"
        );
        assert_eq!(after, before, "the disk as it was");
        assert_eq!(variable(&efivars, "Boot0000"), None, "no entry written");
        assert_eq!(
            variable(&efivars, "BootOrder"),
            Some([7, 0, 0, 0, 0, 0].to_vec())
        );
        // And where what was put back does not settle either, said.
        let (failed, ..) = attempt("unsettled-twice.raw", vec![settles, settles + 1], true);
        let said = atomos_journal::said(failed.expect_err("unsettled").as_ref());
        assert!(
            said.contains(
                "putting it back failed too (making sure it reached the disk: a disk \
                           that did not settle)"
            ),
            "{said}"
        );
    }

    #[test]
    fn a_write_that_fails_anywhere_is_undone_and_the_disk_is_as_it_was() {
        let directory = tempfile::tempdir().expect("a directory");
        let disk = directory.path().join("disk.raw");
        let earlier = a_laptop_s_disk(&disk, 1143);
        let (_, uki, image, held) = built(directory.path());
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&disk)
            .expect("opened");
        let plan = Plan::of(&file, LAPTOP * 512).expect("a plan");
        let system = atomos_image::disk::System {
            image: &image,
            verity: &held.partition,
            held: held.verity,
            version: "20261209T0130Z",
            loader: b"MZ, systemd-boot",
            proof: None,
        };
        let image_at = atomos_image::disk::boot_image(system.version);
        let proof_at = atomos_image::disk::boot_manifest(system.version);
        let files = Files {
            uki: (&image_at, &uki),
            proof: Some((proof_at.clone(), b"atomos-update 1\n")),
            loader: system.loader,
            settings: b"hostname: laptop\n",
            id: Some("0123456789abcdef0123456789abcdef\n"),
            fallback: true,
        };
        let before = fingerprint(&disk);
        let attempt = |refused: Vec<usize>| {
            let failing = Failing {
                file: &file,
                writes: std::cell::Cell::new(0),
                refused,
                settles: std::cell::Cell::new(0),
                unsettled: Vec::new(),
            };
            let esp = (&failing as &dyn Medium, LAPTOP_ESP.0 * 512);
            written(
                &failing,
                esp,
                (&plan, system),
                &files,
                spools(directory.path()),
                None,
            )
        };
        // Every write in turn the one that fails: each time put back whole.
        let mut failed = 0;
        for at in 1.. {
            let Err(error) = attempt(vec![at]) else {
                break;
            };
            let said = atomos_journal::said(error.as_ref());
            assert!(
                said.contains("every byte written was put back as it was")
                    && said.ends_with("a write that failed"),
                "{at}: {said}"
            );
            if at == 1 {
                assert!(said.contains("after writing part of slot A"), "{said}");
            }
            assert_eq!(fingerprint(&disk), before, "after the write {at} failed");
            failed = at;
        }
        assert!(failed > 20, "every step has writes of its own: {failed}");
        // The run in which no write failed: installed.
        let esp = Shared::open(&file, LAPTOP_ESP.0 * 512, LAPTOP_ESP.1 * 512).expect("FAT32");
        assert_eq!(
            esp.file("EFI/ATOMOS/PREVIOUS.EFI").expect("read"),
            Some(earlier)
        );
        assert_eq!(
            esp.file("EFI/BOOT/BOOTX64.EFI").expect("read"),
            Some(b"MZ, systemd-boot".to_vec())
        );
        assert_eq!(esp.file(&image_at).expect("read"), Some(uki.clone()));
        assert_eq!(
            esp.file(&proof_at).expect("read"),
            Some(b"atomos-update 1\n".to_vec())
        );
        // Where putting it back fails too, said.
        // The disk installed now: its second run's third write fails, and
        // putting it back fails at once too.
        let undone = attempt(vec![3, 4]).expect_err("failed, and not put back");
        assert!(
            atomos_journal::said(undone.as_ref()).contains("putting it back failed too"),
            "{}",
            atomos_journal::said(undone.as_ref())
        );
    }

    #[test]
    fn a_pool_a_disk_without_a_table_or_room_and_a_table_without_its_backup_are_refused() {
        let directory = tempfile::tempdir().expect("a directory");
        let (place, settings) = laptop(
            directory.path(),
            "pools:\n  - name: data\n    disks: 1\n    mirrored: false\n    \
             datasets:\n      - name: srv\n        path: /srv\n",
        );
        let disk = directory.path().join("disk.raw");
        a_disk_beside_another_system(&disk, &[], "Basic data partition");
        let refused = |place: &reading::Place, asked: &Where<'_>| {
            format!(
                "{:#}",
                prepared(place, asked, &disk, (true, &no_firmware())).expect_err("refused")
            )
        };
        let pool = refused(&place, &asked(&settings));
        assert!(
            pool.starts_with("the configuration declares the pool data"),
            "{pool}"
        );
        let (place, settings) = laptop(
            directory.path(),
            "users:\n  - name: nick\n    service: false\n",
        );
        let unsettled = refused(&place, &Where::default());
        assert!(
            unsettled.contains("--settings names its file"),
            "{unsettled}"
        );
        let file = reading::Place::File(disk.clone());
        assert!(refused(&file, &asked(&settings)).contains("is no machine of a project"));
        // A backup that is not the table's.
        let opened = std::fs::OpenOptions::new()
            .write(true)
            .open(&disk)
            .expect("opened");
        opened
            .write_all_at(&[0xAB; 512], (SECTORS - 1) * 512)
            .expect("written");
        let backup = refused(&place, &asked(&settings));
        assert!(backup.contains("does not agree with it"), "{backup}");
        // No table at all, and a disk too small.
        opened.write_all_at(&[0; 1024], 0).expect("written");
        let none = refused(&place, &asked(&settings));
        assert!(none.contains("no GUID partition table"), "{none}");
        a_disk_beside_another_system(&disk, &[], "Basic data partition");
        opened.set_len((SECTORS - 8192) * 512).expect("shrunk");
        let table = gpt::write(&Table {
            guid: Guid::from_bytes([9; 16]),
            sectors: SECTORS - 8192,
            partitions: vec![Partition {
                kind: Kind::EfiSystem,
                guid: Guid::from_bytes([1; 16]),
                first: ESP.0,
                sectors: ESP.1,
                name: "ESP".to_owned(),
            }],
        })
        .expect("a table");
        opened.write_all_at(&table.front, 0).expect("written");
        opened
            .write_all_at(&table.back, (SECTORS - 8192 - 33) * 512)
            .expect("written");
        let room = refused(&place, &asked(&settings));
        assert!(
            room.contains("the slots need 16896 MiB in one piece"),
            "{room}"
        );
        // A disk that cannot be written.
        let fixed = directory.path().join("fixed.raw");
        std::fs::write(&fixed, b"x").expect("written");
        std::fs::set_permissions(&fixed, std::os::unix::fs::PermissionsExt::from_mode(0o444))
            .expect("read-only");
        let unwritable = format!(
            "{:#}",
            prepared(&place, &asked(&settings), &fixed, (true, &no_firmware()))
                .expect_err("read-only")
        );
        assert!(unwritable.contains("cannot open"), "{unwritable}");
        let missing = directory.path().join("missing.raw");
        assert!(
            prepared(&place, &asked(&settings), &missing, (true, &no_firmware()))
                .expect_err("no disk")
                .to_string()
                .contains("is not there")
        );
    }

    #[test]
    fn a_device_is_written_only_by_someone_there_to_confirm_it() {
        // Without a terminal, as the tests run: refused before the build, and
        // after it, never written.
        let directory = tempfile::tempdir().expect("a directory");
        let disk = directory.path().join("disk.raw");
        assert!(told(true, false, "laptop", &disk).is_err());
        told(true, true, "laptop", &disk).expect("told by --yes");
        told(false, false, "laptop", &disk).expect("a file is no device");
        let (place, settings) = laptop(
            directory.path(),
            "users:\n  - name: nick\n    service: false\n",
        );
        a_disk_beside_another_system(&disk, &[], "Basic data partition");
        let (uki_at, ..) = built(directory.path());
        let mut ready =
            prepared(&place, &asked(&settings), &disk, (true, &no_firmware())).expect("prepared");
        ready.device = true;
        let unconfirmed = finished(
            ready,
            &uki_at,
            (false, directory.path()),
            &Output::new(false),
        )
        .expect_err("nobody there");
        assert!(
            atomos_journal::said(unconfirmed.as_ref()).contains("laptop"),
            "{}",
            atomos_journal::said(unconfirmed.as_ref())
        );
        let ready =
            prepared(&place, &asked(&settings), &disk, (true, &no_firmware())).expect("prepared");
        let carrying = directory.path().join("carrying.efi");
        let (mut uki, opened) = open(
            &stub(),
            &[] as &[atomos_image::uki::Payload<'_>],
            Section::Cmdline,
        )
        .expect("opened");
        uki.extend_from_slice(b"quiet\0");
        std::fs::write(&carrying, opened.close(uki).expect("closed")).expect("written");
        let slotless = finished(
            ready,
            &carrying,
            (true, directory.path()),
            &Output::new(false),
        )
        .expect_err("no slot");
        assert!(
            atomos_journal::said(slotless.as_ref()).contains("names no slot"),
            "{}",
            atomos_journal::said(slotless.as_ref())
        );
    }

    /// The firmware's variable `name` in `efivars`, as efivarfs has it:
    /// its attributes, then its value.
    fn variable(efivars: &Path, name: &str) -> Option<Vec<u8>> {
        std::fs::read(efivars.join(format!("{name}-{}", atomos_image::boot_order::VENDOR))).ok()
    }

    /// `value` written into `efivars` as the variable `name`.
    fn variable_written(efivars: &Path, name: &str, value: &[u8]) {
        let mut whole = 7u32.to_le_bytes().to_vec();
        whole.extend(value);
        std::fs::write(
            efivars.join(format!("{name}-{}", atomos_image::boot_order::VENDOR)),
            whole,
        )
        .expect("written");
    }

    /// atomos's boot entry for the ESP of [`a_disk_beside_another_system`].
    fn atomos_s_entry() -> atomos_image::load_option::LoadOption {
        atomos_image::load_option::LoadOption::atomos(
            atomos_image::load_option::HardDrive::of_a_gpt(
                1,
                Guid::from_bytes([1; 16]),
                ESP.0,
                ESP.1,
            ),
        )
    }

    /// The other system's boot entry, as its installer wrote one: its loader on
    /// the ESP of [`a_disk_beside_another_system`].
    fn their_entry() -> Vec<u8> {
        atomos_image::load_option::LoadOption {
            description: "Windows Boot Manager".to_owned(),
            path: vec![
                atomos_image::load_option::Node::HardDrive(
                    atomos_image::load_option::HardDrive::of_a_gpt(
                        1,
                        Guid::from_bytes([1; 16]),
                        ESP.0,
                        ESP.1,
                    ),
                ),
                atomos_image::load_option::Node::File(r"\EFI\BOOT\BOOTX64.EFI".to_owned()),
            ],
            ..atomos_s_entry()
        }
        .bytes()
        .expect("small")
    }

    /// This machine as UEFI started it, its variables in `efivars`.
    fn uefi(efivars: &Path) -> super::Machine {
        super::Machine {
            firmware: super::Firmware::Variables(efivars.to_path_buf()),
            ..no_firmware()
        }
    }

    #[test]
    fn on_a_disk_of_a_machine_uefi_started_the_boot_entry_goes_first_in_its_boot_order() {
        // Decision 0061: the fallback path another system's, the disk a
        // block device of this machine, and efivarfs there -- a boot entry
        // naming atomos's systemd-boot on the shared ESP, under the first
        // free number and first in the boot order, the other system's
        // entry and fallback path as they were.
        let directory = tempfile::tempdir().expect("a directory");
        let (place, settings) = laptop(
            directory.path(),
            "users:\n  - name: nick\n    service: false\n",
        );
        let disk = directory.path().join("disk.raw");
        let windows = b"the other system's boot manager".to_vec();
        a_disk_beside_another_system(
            &disk,
            &[atomos_image::fat::File {
                path: "EFI/BOOT/BOOTX64.EFI",
                contents: &windows,
            }],
            "Basic data partition",
        );
        let efivars = directory.path().join("efivars");
        std::fs::create_dir(&efivars).expect("made");
        variable_written(&efivars, "Boot0000", &their_entry());
        variable_written(&efivars, "BootOrder", &[0, 0]);
        let (uki_at, uki, ..) = built(directory.path());
        let mut ready =
            prepared(&place, &asked(&settings), &disk, (true, &no_firmware())).expect("prepared");
        ready.device = true;
        ready.starting = super::starting(
            (&ready.plan, &ready.ours),
            (&disk, true, (8, 0)),
            &uefi(&efivars),
            (directory.path(), &directory.path().join("no.crt")),
        )
        .expect("this machine's");
        let entry = ready
            .starting
            .entry
            .as_ref()
            .map(|entry| format!("{entry:?}"));
        let said = ready.plan.said(
            &disk,
            (&ready.ours, &ready.starting),
            ("20261209T0130Z", false),
        );
        let expected = to_be_written(
            &disk,
            &format!(
                "{}, first in this machine's boot order -- a boot entry of its firmware names the \
                 disk's ESP: the fallback path is another system's",
                atomos_s_entry()
            ),
            Some(
                "off: this machine's firmware starts atomos's boot loader without checking its \
                 signature",
            ),
        );
        assert_eq!(said, expected);
        finished(
            ready,
            &uki_at,
            (true, directory.path()),
            &Output::new(false),
        )
        .expect("installed");
        let mut written = 7u32.to_le_bytes().to_vec();
        written.extend(atomos_s_entry().bytes().expect("small"));
        assert_eq!(variable(&efivars, "Boot0001"), Some(written));
        assert_eq!(
            variable(&efivars, "BootOrder"),
            Some([7, 0, 0, 0, 1, 0, 0, 0].to_vec())
        );
        assert_eq!(
            variable(&efivars, "Boot0000").map(|held| held[4..].to_vec()),
            Some(their_entry())
        );
        atomos_s_files_and_no_others(&File::open(&disk).expect("opened"), uki, windows);
        let mut expected = atomos_output::Summary::new("Installed");
        expected
            .row(["Machine", "laptop"])
            .row(["Disk", &disk.display().to_string()])
            .row(["Machine ID", "made anew"])
            .row([
                "Starts from".to_owned(),
                format!(
                    "EFI/atomos/atomos.efi, systemd-boot, by the boot entry Boot0001, {}, first \
                     in this machine's boot order: the fallback path is another system's and \
                     stays as it was",
                    atomos_s_entry()
                ),
            ]);
        let here = Entry::Here(atomos_s_entry(), efivars.clone(), "a reason");
        assert_eq!(
            installed("laptop", (&Ours::default(), Some(&here), Some(1)), &disk),
            expected
        );
        assert!(
            entry.is_some_and(|entry| entry.starts_with("Here(")),
            "written here"
        );
    }

    #[test]
    fn under_secure_boot_the_certificate_its_db_holds_is_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let (place, settings) = laptop(
            directory.path(),
            "users:\n  - name: nick\n    service: false\n",
        );
        let disk = directory.path().join("disk.raw");
        a_disk_beside_another_system(&disk, &[], "Basic data partition");
        let ready =
            prepared(&place, &asked(&settings), &disk, (true, &no_firmware())).expect("prepared");
        // Under Secure Boot, the certificate its db holds said.
        let trusted = Starting {
            entry: None,
            secure_boot: Some(super::SecureBoot::Trusted(PathBuf::from(
                "/keys/secure-boot-db.crt",
            ))),
        };
        assert!(
            format!(
                "{:?}",
                ready
                    .plan
                    .said(&disk, (&ready.ours, &trusted), ("20261209T0130Z", false))
            )
            .contains(
                "on: this machine's db holds the project's db certificate, /keys/secure-boot-db.crt"
            ),
        );
    }

    #[test]
    fn a_boot_entry_that_cannot_be_written_undoes_the_whole_installation() {
        // The firmware's boot order no list of numbers: refused after the
        // entry was written, which is taken away again, and every byte of
        // the disk put back.
        let directory = tempfile::tempdir().expect("a directory");
        let (place, settings) = laptop(
            directory.path(),
            "users:\n  - name: nick\n    service: false\n",
        );
        let disk = directory.path().join("disk.raw");
        a_disk_beside_another_system(&disk, &[], "Basic data partition");
        let efivars = directory.path().join("efivars");
        std::fs::create_dir(&efivars).expect("made");
        variable_written(&efivars, "BootOrder", &[0, 0, 1]);
        let before = fingerprint(&disk);
        let (uki_at, ..) = built(directory.path());
        let mut ready =
            prepared(&place, &asked(&settings), &disk, (true, &no_firmware())).expect("prepared");
        ready.device = true;
        ready.starting.entry = Some(Entry::Here(atomos_s_entry(), efivars.clone(), "a reason"));
        let failed = finished(
            ready,
            &uki_at,
            (true, directory.path()),
            &Output::new(false),
        )
        .expect_err("no boot order to put it first in");
        let said = atomos_journal::said(failed.as_ref());
        assert!(
            said.contains("every byte written was put back as it was")
                && said.contains("is no list of entries"),
            "{said}"
        );
        assert_eq!(fingerprint(&disk), before, "the disk as it was");
        assert_eq!(variable(&efivars, "Boot0000"), None, "the entry taken away");
        assert_eq!(
            variable(&efivars, "BootOrder"),
            Some([7, 0, 0, 0, 0, 0, 1].to_vec())
        );
    }

    #[test]
    fn where_no_entry_can_be_written_here_the_firmware_the_disk_starts_on_is_told_which() {
        // A disk that is a file -- an image made on a build machine -- or
        // one for another machine is never this machine's firmware's; a
        // device of a machine UEFI did not start, whose variables are not
        // mounted, or which does not start from it, is refused where an
        // entry is needed, and passes where atomos owns the fallback path.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let disk = at.join("disk.raw");
        a_disk_beside_another_system(&disk, &[], "Basic data partition");
        let plan = Plan::of(&File::open(&disk).expect("opened"), SECTORS * 512).expect("a plan");
        let efivars = at.join("efivars");
        std::fs::create_dir(&efivars).expect("made");
        let certificate = at.join("keys/secure-boot-db.crt");
        let (needed, owned) = (
            Ours::default(),
            Ours {
                fallback: true,
                ..Ours::default()
            },
        );
        let asked = |ours: &Ours, device: bool, machine: &super::Machine| {
            super::starting(
                (&plan, ours),
                (&disk, device, (8, 0)),
                machine,
                (at, &certificate),
            )
        };
        let said = |refused: anyhow::Error| atomos_journal::said(refused.as_ref());
        let file = asked(&needed, false, &uefi(&efivars)).expect("a file");
        let Some(Entry::Elsewhere(option, why)) = &file.entry else {
            panic!("a file's entry written here: {file:?}");
        };
        assert_eq!(*option, atomos_s_entry());
        assert!(why.starts_with("the disk is a file"), "{why}");
        assert_eq!(file.secure_boot, None);
        let another = super::Machine {
            another: true,
            ..uefi(&efivars)
        };
        let Some(Entry::Elsewhere(_, why)) =
            asked(&needed, true, &another).expect("for another").entry
        else {
            panic!("an entry for another machine written here");
        };
        assert!(why.contains("--for-another-machine"), "{why}");
        // Refused where an entry is needed.
        let absent = said(asked(&needed, true, &no_firmware()).expect_err("no UEFI"));
        assert!(
            absent.starts_with("this machine was not started by UEFI"),
            "{absent}"
        );
        let unmounted = super::Machine {
            firmware: super::Firmware::Unmounted(efivars.clone()),
            ..no_firmware()
        };
        let refused = said(asked(&needed, true, &unmounted).expect_err("unmounted"));
        assert!(
            refused.contains("are not mounted at") && refused.contains("mount -t efivarfs"),
            "{refused}"
        );
        let elsewhere = said(asked(&needed, true, &uefi(&efivars)).expect_err("not its disk"));
        assert!(
            elsewhere.contains("is not a disk this machine starts from")
                && elsewhere.contains("--for-another-machine"),
            "{elsewhere}"
        );
        // Where atomos owns the fallback path, none is needed: nothing is
        // asked of a firmware that does not start from the disk.
        for machine in [no_firmware(), unmounted, uefi(&efivars)] {
            let starting = asked(&owned, true, &machine).expect("no entry needed");
            assert!(
                starting.entry.is_none() && starting.secure_boot.is_none(),
                "{starting:?}"
            );
        }
        // This machine's disk: its Secure Boot asked, with an entry or
        // without one; under Secure Boot, refused without the certificate.
        variable_written(&efivars, "Boot0000", &their_entry());
        let starting = asked(&owned, true, &uefi(&efivars)).expect("this machine's");
        assert_eq!(
            (starting.entry.is_none(), starting.secure_boot),
            (true, Some(super::SecureBoot::Off))
        );
        variable_written(&efivars, "SecureBoot", &[1]);
        let refused = said(asked(&needed, true, &uefi(&efivars)).expect_err("no certificate"));
        assert!(refused.contains("Secure Boot is on"), "{refused}");
        let unreadable = super::Machine {
            firmware: super::Firmware::Variables(at.join("missing")),
            ..no_firmware()
        };
        assert!(
            said(asked(&needed, true, &unreadable).expect_err("unreadable")).starts_with("reading")
        );
    }

    #[test]
    fn an_installation_for_another_firmware_says_the_entry_it_needs() {
        let disk = Path::new("/dev/disk.raw");
        let file = Some(Entry::Elsewhere(atomos_s_entry(), super::A_FILE));
        let mut expected = atomos_output::Summary::new("Installed");
        expected
            .row(["Machine", "laptop"])
            .row(["Disk", &disk.display().to_string()])
            .row(["Machine ID", "made anew"])
            .row([
                "Starts from".to_owned(),
                format!(
                    "EFI/atomos/atomos.efi, systemd-boot, once the firmware the disk starts on \
                     has the boot entry {} first in its boot order -- none was written: the disk \
                     is a file, which the firmware of the machine it is put in starts, never \
                     this one's. The fallback path is another system's and stays as it was",
                    atomos_s_entry()
                ),
            ]);
        assert_eq!(
            installed("laptop", (&Ours::default(), file.as_ref(), None), disk),
            expected
        );
    }

    #[test]
    fn a_partition_a_disk_of_large_sectors_and_a_mounted_esp_are_refused() {
        let directory = tempfile::tempdir().expect("a directory");
        let disk = directory.path().join("disk.raw");
        std::fs::write(&disk, b"").expect("written");
        let devices = directory.path().join("devices");
        // A file's numbers are nought: what the kernel would say of a device
        // of those, written by hand.
        let sys = devices.join("0:0");
        whole_disk(&disk, (0, 0), &devices).expect("a file is a whole disk");
        std::fs::create_dir_all(sys.join("queue")).expect("made");
        std::fs::write(sys.join("queue/logical_block_size"), "4096\n").expect("written");
        let large = whole_disk(&disk, (0, 0), &devices).expect_err("4096-byte sectors");
        assert!(
            large.to_string().contains("sectors of 4096 bytes"),
            "{}",
            atomos_journal::said(large.as_ref())
        );
        std::fs::write(sys.join("partition"), "1\n").expect("written");
        let partition = whole_disk(&disk, (0, 0), &devices).expect_err("a partition");
        assert!(
            partition.to_string().contains("is a partition"),
            "{}",
            atomos_journal::said(partition.as_ref())
        );
        // The disk's partitions under its numbers, as /sys/dev/block links
        // a device's numbers to its directory -- whatever the path it was
        // reached by is named.
        let laid = directory.path().join("laid.raw");
        a_disk_beside_another_system(&laid, &[], "Basic data partition");
        let plan = Plan::of(&File::open(&laid).expect("opened"), SECTORS * 512).expect("a plan");
        let block = directory.path().join("block");
        let partition = |name: &str, (start, size): (u64, u64), dev: &str| {
            let at = block.join("8:0").join(name);
            std::fs::create_dir_all(&at).expect("made");
            std::fs::write(at.join("start"), format!("{start}\n")).expect("written");
            std::fs::write(at.join("size"), format!("{size}\n")).expect("written");
            std::fs::write(at.join("dev"), format!("{dev}\n")).expect("written");
        };
        partition("sda1", ESP, "8:1");
        partition("sda2", THEIRS, "8:2");
        std::fs::create_dir_all(block.join("8:0/queue")).expect("not a partition");
        let mounts = [
            atomos_mounts::Mount {
                device: "8:1".to_owned(),
                point: PathBuf::from("/boot/efi"),
                options: Vec::new(),
                kind: "vfat".to_owned(),
            },
            atomos_mounts::Mount {
                device: "8:2".to_owned(),
                point: PathBuf::from("/srv/work"),
                options: Vec::new(),
                kind: "btrfs".to_owned(),
            },
        ];
        assert_eq!(
            unmounted(&disk, ((8, 0), &plan), &block, &mounts[1..]).expect("not the ESP"),
            Some("8:1".to_owned()),
            "another partition mounted, and the ESP's numbers"
        );
        assert_eq!(
            unmounted(&disk, ((8, 16), &plan), &block, &mounts).expect("another disk's"),
            None
        );
        let mounted = unmounted(&disk, ((8, 0), &plan), &block, &mounts).expect_err("mounted");
        assert!(
            mounted.to_string().contains("mounted at /boot/efi"),
            "{}",
            atomos_journal::said(mounted.as_ref())
        );
        // A partition the kernel still knows where the slots go.
        partition("sda3", (plan.beside.slots[2].0, 8), "8:3");
        let stale = unmounted(&disk, ((8, 0), &plan), &block, &[]).expect_err("stale");
        assert!(
            stale
                .to_string()
                .starts_with("the kernel knows a partition, sda3, from sector"),
            "{}",
            atomos_journal::said(stale.as_ref())
        );
    }

    #[test]
    fn the_esp_s_own_device_is_opened_for_this_alone_and_one_in_use_is_refused() {
        let directory = tempfile::tempdir().expect("a directory");
        let nodes = directory.path();
        assert!(esp_device(None, nodes).expect("none").is_none());
        assert!(esp_device(Some("8:1"), nodes).expect("no node").is_none());
        std::fs::write(nodes.join("8:1"), [0u8; 4096]).expect("a node");
        let opened = esp_device(Some("8:1"), nodes)
            .expect("opened")
            .expect("a device");
        let flags = rustix::fs::fcntl_getfl(&opened).expect("its flags");
        assert!(flags.contains(rustix::fs::OFlags::DIRECT), "{flags:?}");
        std::fs::create_dir(nodes.join("8:2")).expect("no device");
        assert!(esp_device(Some("8:2"), nodes).is_err());
        let busy = held(
            &nodes.join("8:1"),
            std::io::Error::from_raw_os_error(rustix::io::Errno::BUSY.raw_os_error()),
        );
        assert!(
            busy.to_string()
                .contains("is mounted or held by another program"),
            "{busy}"
        );
        let other = held(&nodes.join("8:1"), std::io::Error::other("refused"));
        assert!(format!("{other:#}").ends_with("8:1: refused"), "{other:#}");
    }
}
