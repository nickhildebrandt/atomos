// SPDX-License-Identifier: Apache-2.0

//! `atomos install`: a machine whose wiring is known in advance, installed
//! from the command line (Q-139, V4, docs/planning/the-installer.md's 5a).
//!
//! What the installer's screens will do, without them: the image built bound
//! to the one machine its settings describe, its disks found by their serials,
//! each held to what it must hold and said by name, each laid out by the one
//! layout every disk of atomos's is ([`atomos_engine::disks`]) -- the
//! partition table, an ESP with the UKI, the machine's ID and the copy of
//! its settings, the system in slot A, and the pool's partition,
//! empty and marked as its member by its number among the pool's disks,
//! which the machine creates the pool on at its first start (Q-370) -- and
//! read back.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error};
use atomos_output::{Output, Summary};
use atomos_pools::Machine;

use crate::admission::{Disk, WholeDiskExclusive};
use crate::device::Device;
use crate::program::{Wanted, Where};
use crate::{build, reading, vault};

mod beside;
mod boot_entry;
mod device_path;
pub(crate) mod finished;
mod firmware;
mod serial;

/// Where the kernel says what it knows of a block device, by its numbers:
/// what a disk opened is, whatever name it was reached by.
const DEVICES: &str = "/sys/dev/block";

/// Where on every disk's ESP the machine's ID and its settings go: eight and
/// three, as atomos's FAT writer writes, and where `atomos-init` reads the ID
/// (`EFI/atomos/machine.id`, in whichever case).
const ID_ON_THE_ESP: &str = "EFI/ATOMOS/MACHINE.ID";
const SETTINGS_ON_THE_ESP: &str = "EFI/ATOMOS/SETTINGS.YML";

/// One disk to install: the pool it is of and which member of it, counted
/// from one, the GUID of that member's partition, its serial, where it is,
/// and how large -- every fact of it read once, as it was admitted
/// ([`crate::admission`]).
struct Target {
    pool: String,
    member: u32,
    /// Drawn at random (Q-370): the machine takes the partition as a member
    /// by the GUID its ESP lists, which nobody may foresee.
    partition: atomos_image::gpt::Guid,
    serial: String,
    /// How it is known to be the disk of that serial
    /// ([`serial::identified`]).
    identification: serial::Identification,
    path: PathBuf,
    bytes: u64,
    /// The size of its logical sector, which it is laid out in.
    sector: atomos_image::sector::Size,
    device: bool,
    /// The kernel's numbers for what was opened at `path`: nought for a
    /// file.
    numbers: (u32, u32),
    /// What it is as it is confirmed: a device's name as the kernel gives
    /// it and what it is as a person recognises it, a file's size.
    said: String,
}

/// `atomos install`, as the command line asks it: the one machine its
/// configuration names, onto its disks.
///
/// # Errors
///
/// As [`install`], or a configuration that names more than one machine, or
/// no machine of a project.
pub(crate) fn command(
    asked: &crate::command_line::arguments::Command,
    yes: bool,
    output: &Output,
) -> Result<(), Error> {
    let crate::command_line::arguments::Command::Install {
        config,
        settings,
        disks,
        programs,
        manual,
        desktop,
        cache,
        keys,
        beside,
        for_another_machine,
        image: given,
        sector_size,
    } = asked
    else {
        anyhow::bail!("atomos install was not asked for");
    };
    // Root writes disks and never builds: building and writing are two
    // privileges, and the project's keys are their owner's.
    finished::not_built_by_root(
        given.as_deref(),
        atomos_syscall::process::geteuid().is_root(),
    )?;
    let places = reading::places(config.as_deref())?;
    let [place] = places.as_slice() else {
        anyhow::bail!(
            "an installation is of one machine, and this names {}: name the machine",
            places.len()
        );
    };
    let reading::Place::Machine { project, name, .. } = place else {
        anyhow::bail!(
            "{} is no machine of a project: an installation is of a project's machine",
            place.file().display()
        );
    };
    // The build's files beside what the disks are written from, not in the
    // working directory: what is installed is the disks.
    let into = written_beside(cache.as_ref())?.join(name);
    let asked = Where {
        output: Some(&into),
        programs: crate::program::given(programs)?,
        manual: manual.as_ref(),
        desktop: desktop.as_ref(),
        cache: cache.as_ref(),
        keys: keys.as_ref(),
        settings: Some(settings),
        ..Where::default()
    };
    let given = given
        .as_deref()
        .map(|uki| finished::verified(place, uki, keys.as_ref(), output))
        .transpose()?;
    let installed = match beside {
        Some(disk) => {
            let machine = self::beside::Machine::this(*for_another_machine);
            let prepared =
                self::beside::prepared(place, &asked, (disk, *sector_size), (yes, &machine))?;
            let built = match given {
                Some(uki) => uki,
                None => image(place, &asked, yes, output)?,
            };
            let spools = written_beside(cache.as_ref())?;
            self::beside::finished(prepared, &built, (yes, &spools), output)?
        }
        None => install(
            (place, project, name),
            &asked,
            (disks, yes, *for_another_machine, *sector_size),
            given.as_deref(),
            output,
        )?,
    };
    // Every way of installing ends here, so that none lays a disk that is a
    // file without the record of what it holds.
    recorded_beside(
        &installed.built.with_extension("manifest.json"),
        installed.files.iter().map(PathBuf::as_path),
    )
}

/// What an installation wrote, every way of installing alike: the UKI it
/// was installed from, whose build's record lies beside it, and each disk
/// it wrote that is a file -- not a device -- which [`command`] lays that
/// record beside ([`recorded_beside`]).
#[derive(Debug)]
pub(crate) struct Installed {
    built: PathBuf,
    files: Vec<PathBuf>,
}

/// A machine the field has, which an installation is of: never one of the
/// test world alone (decision 0277 §5), which nothing installs.
///
/// # Errors
///
/// `config`'s target is the test world's.
fn of_the_field(name: &str, config: &atomos_config::schema::Config) -> Result<(), Error> {
    anyhow::ensure!(
        config.target.value.delivered(),
        "{name} is of the test world alone, and installed onto no disk: {} -- nothing has been \
       built or written",
        atomos_config::schema::TEST_WORLD_ALONE
    );
    Ok(())
}

/// Refused where the vault of `config`, the machine `name`, is opened by its
/// TPM: atomos Setup alone seals it there, as it installs the machine
/// (decision 0258), and Setup is not built (M8.24) -- installed any other
/// way, the machine finds no seal at its first start and stops at every
/// start. Said before anything is built or written, by every command that
/// writes a machine's disk; the warning `unbuilt-tpm-staging` says it at
/// every build, and both go when Setup is built.
///
/// # Errors
///
/// A vault the TPM opens, said with why and what ends it.
pub(crate) fn sealed_by_setup_alone(
    name: &str,
    config: &atomos_config::schema::Config,
) -> Result<(), Error> {
    if config
        .vault
        .as_ref()
        .is_some_and(|vault| vault.value.unlock.value == atomos_config::schema::vault::Unlock::Tpm)
    {
        anyhow::bail!(
            "{name}'s vault is opened by its TPM, and only atomos Setup seals it there, as it \
           installs the machine (decision 0258), which is not built yet (M8.24): installed \
           otherwise, {name} would find no seal at its first start and stop at every start, \
           so nothing has been built or written -- Setup installs it once it is built \
           (`unbuilt-tpm-staging`)"
        );
    }
    Ok(())
}

/// The image built for an installation, or for a publication (`atomos
/// publish`): the file of the first format the configuration names.
///
/// # Errors
///
/// A build that fails, or one that placed no file.
pub(crate) fn image(
    place: &reading::Place,
    asked: &Where<'_>,
    yes: bool,
    output: &Output,
) -> Result<PathBuf, Error> {
    // The command's one build: its hold on the cache, and the collection
    // once it is done, whether it went through or not.
    let made = crate::cache::Commanding::holding(
        asked.cache,
        (std::slice::from_ref(place), asked.cache_size),
        Some(output),
        |command| {
            build::build(
                place,
                (asked, command),
                crate::program::Inputs::NOW,
                Wanted::WhatShips,
                (output, &vault::Asking::new(yes)),
                build::Afterwards::Told,
            )
        },
    )?;
    Ok(made.uki)
}

/// Install the machine `place` describes -- `name`, of the project whose
/// file is `project` -- bound by the settings at `settings`, onto its disks
/// -- found by their serials, or as `named` names them (`<serial>=<path>`)
/// -- from the finished build at `given`, verified already, or one built
/// here; for `another` machine where the command says so, whose hardware is
/// not held to the image here ([`destination`]).
///
/// # Errors
///
/// What stops it, said before anything is written where it can be: a build
/// that fails, a disk not found, too small, or not confirmed -- or what went
/// wrong writing one.
pub(crate) fn install(
    (place, project, name): (&reading::Place, &Path, &str),
    asked: &Where<'_>,
    (named, yes, another, files): (&[String], bool, bool, Option<atomos_image::sector::Size>),
    given: Option<&Path>,
    output: &Output,
) -> Result<Installed, Error> {
    let (config, _) = reading::assembled(project, name)?;
    // A virtual machine's disk is written into a file by the installer,
    // never installed onto disks (decision 0141): one way for each.
    of_the_field(name, &config)?;
    if config.target.value == atomos_config::schema::Target::Vm {
        anyhow::bail!(
            "{name} is a virtual machine, which is installed onto no disk: its disk is written \
           into a file as the one raw image every hypervisor imports -- `atomos installer \
           write {name}.img {}` -- and nothing has been built or written",
            place.file().display()
        );
    }
    sealed_by_setup_alone(name, &config)?;
    let settings_at = asked
        .settings
        .context("an installation is of one machine: --settings names its file")?;
    // Read again by the build, held there to who names the machine.
    let (settings, machine) = crate::machine::installed(settings_at, name)?;
    let named = named_disks(named)?;
    // Every disk admitted before the build, which takes minutes, and before
    // anything is asked: a refusal of any one comes while nothing has been
    // written, and what was admitted is what is written.
    let reader = serial::Reader::under_yes(yes);
    let (targets, disks) = disks_of(&settings, &named, files, (&serial::Sources::this(), reader))?;
    // A run that would stop to ask, with nobody there to answer, is refused
    // now too (§6b).
    if targets.iter().any(|target| target.device) && !yes && !atomos_tui::attended() {
        return Err(atomos_tui::Error::Unattended(format!(
            "installing {} onto {} disk(s)",
            machine,
            targets.len()
        ))
        .into());
    }
    let built = match given {
        Some(uki) => uki.to_path_buf(),
        None => image(place, asked, yes, output)?,
    };
    // And the system for every disk's slot A, which the build wrote beside
    // the UKI and its command line names (decision 0061).
    let (uki, slot) = crate::slot::read(&built)?;
    // The machine held to what the image needs before anything is written.
    let here = Machine::this();
    let devices = Path::new(DEVICES);
    let carried = targets.iter().map(|target| {
        (
            target.device,
            external(&here, (target.device, target.numbers), devices),
        )
    });
    let whose = destination(another, carried);
    hardware_held(&config, &built, (&whose, this_machine()), output)?;
    // The hardware the settings select, said where it is not this
    // machine's: installed from the build PC onto a disk it carries to the
    // machine, nothing of the selection was found here (decision 0133).
    selection_said(output, &settings, &whose, Path::new("/"));
    let system = slot.in_its_slot();
    let id = fresh_machine_id()?;
    let settings_text =
        std::fs::read(settings_at).with_context(|| format!("reading {}", settings_at.display()))?;
    let listed = listed(&config, (&targets, &here, devices), &machine)?;
    let beside = [
        atomos_image::fat::File {
            path: ID_ON_THE_ESP,
            contents: id.as_bytes(),
        },
        atomos_image::fat::File {
            path: SETTINGS_ON_THE_ESP,
            contents: &settings_text,
        },
        atomos_image::fat::File {
            path: atomos_image::disk::MEMBERS_FILE,
            contents: listed.as_bytes(),
        },
    ];
    // Every disk held to what it must hold before any is written.
    let layouts = laid_out(&config, (&uki, &beside), Some(system), &targets, &machine)?;
    let laid = layouts
        .iter()
        .map(crate::device::Laid::disk)
        .collect::<Result<Vec<_>, Error>>()?;
    if targets.iter().any(|target| target.device) && !yes {
        confirmed(&machine, &targets, output)?;
    }
    let beside = written_beside(asked.cache)?;
    let written = targets
        .iter()
        .zip(disks)
        .zip(&laid)
        .map(|((target, disk), laid)| written(target, disk, laid, &beside, output))
        .collect::<Result<Vec<_>, Error>>()?;
    read_back(&targets, written, &uki, &machine, output)?;
    // Last, once every disk holds what it starts (decision 0102).
    let firmware = firmware::Firmware::found(
        Path::new(atomos_init::esp::EFIVARS),
        &atomos_mounts::table().unwrap_or_default(),
    );
    let entries = entries_first(&firmware, &whose, (&layouts, &targets), Path::new(DEVICES));
    output.summary(&installed(&machine, &id, &targets, &entries));
    Ok(Installed {
        files: targets
            .into_iter()
            .filter(|target| !target.device)
            .map(|target| target.path)
            .collect(),
        built,
    })
}

/// The boot entries an installation onto disks of atomos's own writes into
/// this machine's firmware (decision 0102): for each disk of `layouts`, one
/// that names the systemd-boot at its ESP's fallback path and hands it no
/// load options -- where the firmware's own entry for a disk may hand what
/// it starts data of its own -- first in the boot order, in the order the
/// disks are given; only where every disk is a device fixed in this machine
/// (`whose`) and the firmware's variables are at `firmware`. Each names its
/// disk by the path the firmware names it by, as the kernel numbers the
/// disk of each of `targets` under `devices`, where the firmware's own
/// entry for the disk confirms it ([`device_path::confirmed`]), or else its
/// partition alone, and why. Their numbers;
/// or why none was written, and the firmware starts each disk by its
/// fallback path. Nothing is deleted, and an entry that names the same file
/// on the same ESP already is taken again, and the boot order is written
/// once ([`boot_entry::Efivars::all_first`]).
fn entries_first(
    firmware: &firmware::Firmware,
    whose: &Destination,
    (layouts, targets): (&[atomos_image::disk::Layout<'_>], &[Target]),
    devices: &Path,
) -> Result<Vec<Written>, String> {
    use atomos_image::load_option::{FALLBACK, HardDrive, LoadOption};
    let at = match (whose, firmware) {
        (Destination::Another(why), _) => return Err(why.clone()),
        (Destination::This, firmware::Firmware::Variables(at)) => at,
        (Destination::This, firmware::Firmware::Unmounted(at)) => {
            return Err(format!(
                "this machine's firmware variables are not mounted at {}",
                at.display()
            ));
        }
        (Destination::This, firmware::Firmware::Absent) => {
            return Err("this machine was not started by UEFI".to_owned());
        }
    };
    let efivars = boot_entry::Efivars::at(at);
    let mut options = Vec::new();
    let mut named = Vec::new();
    for (layout, target) in layouts.iter().zip(targets) {
        let (first, sectors) = atomos_image::disk::place(&layout.data, layout.sector).esp;
        let (disk, how) = device_path::confirmed(&efivars, devices, target.numbers);
        options.push((
            LoadOption::atomos(
                &disk,
                HardDrive::of_a_gpt(1, layout.esp, first, sectors),
                FALLBACK,
            ),
            layout.esp,
        ));
        named.push(how);
    }
    // The boot order written once, the first disk first.
    match efivars.all_first(&options, FALLBACK) {
        Ok(numbers) => Ok(numbers
            .into_iter()
            .zip(named)
            .map(|(number, named)| Written { number, named })
            .collect()),
        Err(error) => Err(not_written(&error, &efivars.undo())),
    }
}

/// A boot entry [`entries_first`] wrote: its number, and how it names its
/// disk -- by its path, as the firmware's own entry of that number does, or
/// by its partition alone, and why ([`device_path::confirmed`]).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Written {
    number: u16,
    named: Result<u16, String>,
}

/// Why no boot entry stands: `error` stopped the writing, and `failed` is
/// what of it could not be taken back ([`boot_entry::Efivars::undo`]).
fn not_written(error: &anyhow::Error, failed: &[String]) -> String {
    let undone = if failed.is_empty() {
        "every one written was taken back".to_owned()
    } else {
        format!(
            "and taking back what was written failed too ({})",
            failed.join("; ")
        )
    };
    format!(
        "writing them failed ({}), {undone}",
        atomos_error::said(error.as_ref())
    )
}

/// Whose hardware an installation is held to (decision 0099): this
/// machine's, read under its root, only where every disk written is a
/// device fixed in it; another machine's, never judged here, where the
/// command says so, a disk is a file -- an image written onto a disk later
/// -- or a disk is carried by what anybody takes to another machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Destination {
    /// This machine, every disk a device fixed in it.
    This,
    /// Another machine, for the reason said.
    Another(String),
}

/// A machine whose hardware is read: its root, and what its processor has.
type Hardware<'a> = (
    &'a Path,
    std::collections::BTreeSet<atomos_hardware::capability::Capability>,
);

/// This machine, as its hardware is read: from its root, and its
/// processor's by CPUID.
fn this_machine() -> Hardware<'static> {
    (Path::new("/"), atomos_hardware::cpuid::capabilities())
}

/// Whose hardware an installation onto `disks` is held to -- each a device
/// or a file, with what carries it where that is anything anybody takes
/// out ([`atomos_hardware::transport::external`]) -- `another` where the
/// command says it is for another machine (`--for-another-machine`).
pub(super) fn destination(
    another: bool,
    disks: impl IntoIterator<Item = (bool, Option<&'static str>)>,
) -> Destination {
    if another {
        return Destination::Another(
            "the command says the disks are for another machine (--for-another-machine)".to_owned(),
        );
    }
    for (device, carried) in disks {
        if !device {
            return Destination::Another(
                "a disk is a file, an image written onto a disk later".to_owned(),
            );
        }
        if let Some(carried) = carried {
            return Destination::Another(format!(
                "{carried}, and a disk anybody can take out is another machine's -- give \
               --disk a disk fixed in this machine to have this one held to the image"
            ));
        }
    }
    Destination::This
}

/// The machine an installation is for held to what the build at `built`
/// needs of its hardware, as the record beside it says (the owner's
/// decision of 2026-12-16), before anything is written: where it is this
/// machine ([`Destination::This`]), its hardware read under `root` and its
/// processor's as `processor` says, refused below the minimum, and below the
/// recommended level where `config` does not acknowledge the shortfall
/// ([`atomos_config::requirements::held`], decision 0154).
/// Another machine's is said to be checked by nothing here, and why: by its
/// own updates, which refuse what it cannot carry, and `atomos doctor` on
/// it. Its build is held to saying what it needs all the same.
///
/// # Errors
///
/// A record that says nothing of the requirements, hardware that does not
/// read, or a machine that falls short: each with nothing written.
fn hardware_held(
    config: &atomos_config::schema::Config,
    built: &Path,
    (destination, (root, processor)): (&Destination, Hardware<'_>),
    output: &Output,
) -> Result<(), Error> {
    let requirements = crate::doctor::required(built)
        .context("before anything is written, and nothing has been written")?;
    if let Destination::Another(why) = destination {
        output.note(&format!(
            "The machine's hardware is not checked here: {why}. Its updates refuse what it \
           cannot carry, and `atomos doctor` on it says whether it carries the image"
        ));
        return Ok(());
    }
    let inventory = atomos_hardware::inventory::Inventory::of(root, processor).context(
        "reading this machine's hardware, which the image is held to before anything is \
               written: nothing has been written",
    )?;
    let judgement = atomos_hardware::judged::judged(&requirements, &inventory);
    let said = atomos_config::requirements::held(
        &atomos_config::requirements::acknowledged(config),
        &judgement,
    )
    .context("this machine does not carry the image, and nothing has been written")?;
    reading::warned(output, &said);
    Ok(())
}

/// The warning that the hardware the settings select was not detected on
/// the machine that installs it (decision 0133), where it was not: the
/// disks are another machine's (`whose`) -- installed from the build PC
/// onto a disk it carries to the machine, a file, or said to be for
/// another -- or a socket a network is bound to, by its hardware address or
/// its PCI slot, is none of this machine's, read under `root`. Nothing
/// where every disk is a device fixed in this machine and every socket the
/// settings name is here: it is the machine.
/// [`selection_not_detected`] said on `output`, where it is; whether it
/// was.
pub(super) fn selection_said(
    output: &Output,
    settings: &atomos_settings::Settings,
    whose: &Destination,
    root: &Path,
) -> bool {
    let warning = selection_not_detected(settings, whose, root);
    if let Some(warning) = &warning {
        reading::warn(output, warning);
    }
    warning.is_some()
}

fn selection_not_detected(
    settings: &atomos_settings::Settings,
    whose: &Destination,
    root: &Path,
) -> Option<atomos_config::warnings::Warning> {
    let here = sockets_here(root);
    let named = sockets_named(settings);
    let absent: Vec<&str> = named
        .iter()
        .filter(|socket| !here.contains(socket.as_str()))
        .map(String::as_str)
        .collect();
    let mut why = Vec::new();
    if let Destination::Another(another) = whose {
        why.push(format!("the disks are for another machine: {another}"));
    }
    if !absent.is_empty() {
        why.push(format!(
            "the sockets {} are not on this machine",
            absent.join(", ")
        ));
    }
    if why.is_empty() {
        return None;
    }
    let machine = settings.hostname.as_deref().unwrap_or("the machine");
    let sockets = if named.is_empty() {
        String::new()
    } else {
        format!(
            "each socket the settings name -- {} -- is there and that ",
            named.join(", ")
        )
    };
    Some(atomos_config::warnings::Warning::new(
        &atomos_config::warnings::HARDWARE_SELECTION_NOT_DETECTED,
        format!(
            "the hardware selection -- which socket each network is on, which disk each pool is \
           -- is {machine}'s, as its settings name it, and was NOT DETECTED on the machine \
           installing it: {}. Before the disks go into {machine} and it first starts, check \
           on {machine} that {sockets}each pool's disk is the one its serial names: a network \
           bound to a socket the machine does not have does not come up. `atomos doctor` on \
           {machine} says whether it carries the image; installed on {machine} itself, the \
           selection is detected",
            why.join("; and ")
        ),
    ))
}

/// The sockets the settings bind a network to, by hardware address or PCI
/// slot, a bond's by each of its own, each once and in order.
fn sockets_named(settings: &atomos_settings::Settings) -> Vec<String> {
    let mut named: Vec<String> = Vec::new();
    for wiring in &settings.networks {
        let sockets = settings
            .bonds
            .iter()
            .find(|bond| bond.name == wiring.socket)
            .map_or_else(|| vec![wiring.socket.clone()], |bond| bond.sockets.clone());
        for socket in sockets {
            if !named.contains(&socket) {
                named.push(socket);
            }
        }
    }
    named
}

/// The sockets of the machine whose root is `root`, as the settings name
/// one: each network interface's hardware address, as the kernel writes it in lower case, and the
/// PCI slot of the device under it, `pci-0000:03:00.0`.
fn sockets_here(root: &Path) -> std::collections::BTreeSet<String> {
    let mut here = std::collections::BTreeSet::new();
    let interfaces = root.join("sys/class/net");
    for interface in std::fs::read_dir(&interfaces)
        .into_iter()
        .flatten()
        .flatten()
    {
        let at = interface.path();
        if let Ok(address) = std::fs::read_to_string(at.join("address")) {
            here.insert(address.trim().to_owned());
        }
        if let Some(slot) = std::fs::read_link(at.join("device"))
            .ok()
            .and_then(|device| {
                device
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
            })
        {
            here.insert(format!("pci-{slot}"));
        }
    }
    here
}

/// The partitions the machine may create its pools on, every disk's, as
/// every disk's ESP lists them (Q-370): `targets` laid out, each with the
/// GUID drawn for it, on what carries its disk as `machine` finds it, the
/// device's name the one `devices` gives its numbers -- and
/// a disk anybody can take out refused for a pool whose configuration does
/// not say `external`, which the machine would refuse.
fn listed(
    config: &atomos_config::schema::Config,
    (targets, machine, devices): (&[Target], &Machine, &Path),
    hostname: &str,
) -> Result<String, Error> {
    let layouts = laid_out(config, (&[], &[]), None, targets, hostname)?;
    let mut out = String::new();
    for (layout, target) in layouts.iter().zip(targets) {
        let carried = transport_of(machine, target, devices);
        let external = config
            .pools
            .iter()
            .any(|pool| pool.name.value == target.pool && pool.is_external());
        if carried == atomos_image::disk::Transport::External && !external {
            anyhow::bail!(
                "{} is a disk anybody can take out, and the configuration of the pool {} keeps \
               its members on the machine's own disks, as the machine would hold it to: \
               install it on a disk fixed in the machine, or say external: true of the pool",
                target.path.display(),
                target.pool
            );
        }
        out.push_str(&atomos_engine::disks::listed(&layout.data, carried));
    }
    Ok(out)
}

/// What carries the disk of `target` (Q-370), as the check of a pool's
/// members reads it on `machine` when the machine takes the disk's member:
/// for a device, what the kernel says of the device that was opened -- its
/// name the one `devices` gives its numbers, never the name of the link it
/// was reached by; for a file -- an image written onto a disk later -- one
/// fixed in the machine. A disk the list says is carried otherwise than the
/// machine finds it is refused there, never taken.
fn transport_of(
    machine: &Machine,
    target: &Target,
    devices: &Path,
) -> atomos_image::disk::Transport {
    match external(machine, (target.device, target.numbers), devices) {
        Some(_) => atomos_image::disk::Transport::External,
        None => atomos_image::disk::Transport::Internal,
    }
}

/// What carries the disk opened as `numbers` where it is a `device` and
/// anybody can take it out -- USB, a card reader, Thunderbolt, IEEE 1394, a
/// removable medium -- as the kernel on `machine` says of the device its
/// numbers name in `devices`; nothing for a file, numbers the kernel has no
/// name for, or a disk fixed in the machine.
fn external(
    machine: &Machine,
    (device, (major, minor)): (bool, (u32, u32)),
    devices: &Path,
) -> Option<&'static str> {
    let name = device
        .then(|| std::fs::read_link(devices.join(format!("{major}:{minor}"))).ok())
        .flatten()
        .and_then(|real| Some(real.file_name()?.to_string_lossy().into_owned()))?;
    let disk = machine.block.join(name);
    atomos_hardware::transport::external(&disk, &disk)
}

/// Each of `targets` laid out, every one held to what it must hold before
/// any is written.
fn laid_out<'a>(
    config: &atomos_config::schema::Config,
    (uki, beside): (&'a [u8], &'a [atomos_image::fat::File<'a>]),
    system: Option<atomos_image::disk::System<'a>>,
    targets: &[Target],
    hostname: &str,
) -> Result<Vec<atomos_image::disk::Layout<'a>>, Error> {
    // The machine creates each pool on exactly the disks its configuration
    // says it has, and waits for every one (Q-370).
    for pool in &config.pools {
        let given = targets
            .iter()
            .filter(|target| target.pool == pool.name.value)
            .count();
        if u32::try_from(given).ok() != Some(pool.disks.value) {
            anyhow::bail!(
                "the settings give the pool {} {given} disk(s), and its configuration says {}: \
               the machine creates it on exactly those it is given",
                pool.name.value,
                pool.disks.value
            );
        }
    }
    targets
        .iter()
        .map(|target| {
            atomos_engine::disks::installed_disk(
                config,
                (uki, beside),
                system,
                (&target.pool, target.member, target.partition),
                (target.bytes, target.sector),
                (hostname, &target.serial),
            )
            .with_context(|| {
                format!(
                    "{} ({}, of the pool {})",
                    target.path.display(),
                    target.serial,
                    target.pool
                )
            })
        })
        .collect()
}

/// Every disk read back (§7) through `written`, what each of `targets` was
/// written through, never its name: the UKI its ESP holds, where the
/// firmware looks, the one built.
fn read_back(
    targets: &[Target],
    written: Vec<std::fs::File>,
    uki: &[u8],
    hostname: &str,
    output: &Output,
) -> Result<(), Error> {
    let route = output.route(format!("Install {hostname}"));
    let checking = route.add("Read every disk back");
    route.plan();
    route.run(checking, || {
        for (target, file) in targets.iter().zip(written) {
            let back = || format!("reading {} back", target.path.display());
            // Its length, and read from its start.
            let length =
                std::io::Seek::seek(&mut &file, std::io::SeekFrom::End(0)).with_context(back)?;
            std::io::Seek::rewind(&mut &file).with_context(back)?;
            let read =
                atomos_image::read::from_reader(&file, length, &target.path).with_context(back)?;
            if read.uki != uki {
                anyhow::bail!(
                    "{} does not start what was built: its ESP holds another UKI",
                    target.path.display()
                );
            }
        }
        Ok::<_, anyhow::Error>(())
    })
}

/// What an installation says when it is done: the machine, its ID, each
/// disk, and the boot entries `entries` written, or why none was
/// ([`entries_first`]).
fn installed(
    hostname: &str,
    id: &str,
    targets: &[Target],
    entries: &Result<Vec<Written>, String>,
) -> Summary {
    let mut summary = Summary::new("Installed");
    summary.row(["Machine", hostname]);
    summary.row(["Machine ID", id.trim()]);
    for target in targets {
        let serial = match target.identification {
            serial::Identification::BySerial => target.serial.clone(),
            serial::Identification::Unidentified { .. } => format!(
                "{}, named by --disk: no serial identifies it",
                target.serial
            ),
        };
        summary.row([
            &format!("Pool {}", target.pool),
            &format!(
                "{} ({serial}), {}",
                target.path.display(),
                gibibytes(target.bytes)
            ),
        ]);
    }
    let started = match entries {
        Ok(written) => {
            let named = written
                .iter()
                .map(|entry| {
                    format!(
                        "; {}: {}",
                        atomos_image::boot_order::entry(entry.number),
                        device_path::said(&entry.named)
                    )
                })
                .collect::<Vec<_>>()
                .concat();
            format!(
                "{}: systemd-boot at each disk's EFI/BOOT/BOOTX64.EFI, first in this machine's \
               boot order and handed no load options{named}",
                written
                    .iter()
                    .map(|entry| atomos_image::boot_order::entry(entry.number))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        }
        Err(why) => format!(
            "none written -- {why}: the firmware starts each disk by its fallback path, \
           EFI/BOOT/BOOTX64.EFI"
        ),
    };
    summary.row(["Boot entries".to_owned(), started]);
    summary
}

/// Where an installation writes what it builds and the images of the
/// devices it writes: a directory of its own under the cache -- the one
/// named, or the user's, as a build's -- that nobody else may write to. Never
/// the system's temporary directory: an installation writing over a device
/// runs as root, and a name there every user can predict is one another can
/// make first, a link to a file root would then write over.
///
/// # Errors
///
/// No cache to put it under, or the directory cannot be made its own.
pub(crate) fn written_beside(cache: Option<&PathBuf>) -> Result<PathBuf, Error> {
    use std::os::unix::fs::PermissionsExt as _;
    let under = match cache {
        Some(cache) => cache.clone(),
        None => crate::program::default_cache()?,
    };
    let beside = under.join("atomos-install");
    std::fs::create_dir_all(&beside).with_context(|| format!("making {}", beside.display()))?;
    #[expect(
        clippy::disallowed_methods,
        reason = "the installation's directory is its owner's alone at 0700: nobody else makes a \
                name in it first"
    )]
    std::fs::set_permissions(&beside, std::fs::Permissions::from_mode(0o700))
        .with_context(|| format!("making {} its own", beside.display()))?;
    Ok(beside)
}

/// The build's record at `record` laid beside each disk of `files` that is a
/// file, as `<disk>.manifest.json`, as the build lays it beside its image:
/// a disk image `atomos test` boots is held to what the version it holds
/// keeps by that record, one way for a build's image and an installed disk
/// (REQ-TESTIMAGE-11). A device carries none; the machine it goes into reads
/// its own system.
///
/// # Errors
///
/// The record unread, or a copy of it not written.
fn recorded_beside<'a>(record: &Path, files: impl Iterator<Item = &'a Path>) -> Result<(), Error> {
    for file in files {
        let at = file.with_extension("manifest.json");
        // Its bytes read and written, a record and no program: none of its
        // modes is carried over (CONTRIBUTING.md §5d rule 36).
        std::fs::read(record)
            .and_then(|held| std::fs::write(&at, held))
            .with_context(|| {
                format!(
                    "laying {}, the record of the version written onto {}, beside it as {}",
                    record.display(),
                    file.display(),
                    at.display()
                )
            })?;
    }
    Ok(())
}

/// The disks `--disk` names, by their serials.
fn named_disks(named: &[String]) -> Result<BTreeMap<String, PathBuf>, Error> {
    let mut out = BTreeMap::new();
    for one in named {
        let (serial, path) = one
            .split_once('=')
            .filter(|(serial, path)| !serial.is_empty() && !path.is_empty())
            .with_context(|| format!("--disk {one:?}: it is <serial>=<path>"))?;
        if out.insert(serial.to_owned(), PathBuf::from(path)).is_some() {
            anyhow::bail!("--disk names {serial} twice");
        }
    }
    Ok(out)
}

/// Each disk the settings put a pool on, named by `--disk` or found among
/// the disks attached by its serial, as `sources` read them, held to that
/// serial ([`serial::identified`]) as the confirmation's `reader` needs, and
/// admitted to be written over whole
/// ([`crate::admission::WholeDiskExclusive`]) -- every one before any is
/// written, and before the build -- with what it is, read as it was
/// admitted: where it is, how large and of which sectors, a file's `files`,
/// 512 where it is not given. What each was admitted as, opened as it is
/// written: nothing can take a disk between its admission and its writing.
///
/// # Errors
///
/// No pool on a disk, a disk not found, one whose serial is another or --
/// read by nobody -- one shown with a serial that is not the one named, one
/// disk named for two members, or what the admission refuses of any one --
/// the serial and the pool said with it -- each while nothing has been
/// written.
fn disks_of(
    settings: &atomos_settings::Settings,
    named: &BTreeMap<String, PathBuf>,
    files: Option<atomos_image::sector::Size>,
    (sources, reader): (&serial::Sources<'_>, serial::Reader),
) -> Result<(Vec<Target>, Vec<Disk<Device>>), Error> {
    if settings.pools.is_empty() {
        anyhow::bail!(
            "the settings put no pool on a disk: an installation is its disks, each a pool's"
        );
    }
    // Every disk found before any is admitted, and told apart by what was
    // opened: a disk is one member, which written twice would be written
    // over by its second.
    let mut found: Vec<(&str, u32, &String, crate::admission::Found, _)> = Vec::new();
    for pool in &settings.pools {
        for (member, serial) in (1..).zip(&pool.disks) {
            let path = match named.get(serial) {
                Some(path) => path.clone(),
                None => self::serial::found(serial, sources)?,
            };
            let of = || format!("the disk {serial} of the pool {}", pool.pool);
            let disk = crate::admission::Found::at(&path).with_context(of)?;
            let identification =
                self::serial::identified(serial, &disk, sources, reader).with_context(of)?;
            if let Some((_, _, other, before, _)) = found
                .iter()
                .find(|(_, _, _, before, _)| before.identity() == disk.identity())
            {
                anyhow::bail!(
                    "{} is the disk {} is, named for both {other} and {serial}: a disk is one \
                   member of one pool -- name each disk once, and nothing has been written",
                    path.display(),
                    before.path().display()
                );
            }
            found.push((&pool.pool, member, serial, disk, identification));
        }
    }
    let mut targets = Vec::new();
    let mut disks = Vec::new();
    for (pool, member, serial, disk, identification) in found {
        let path = disk.path().to_path_buf();
        let admitted = disk
            .admitted(&WholeDiskExclusive, files)
            .with_context(|| format!("the disk {serial} of the pool {pool}"))?;
        let said = match &admitted.disk {
            Disk::Device(device) => device.to_string(),
            Disk::FileStandIn(_) => gibibytes(admitted.bytes),
        };
        targets.push(Target {
            pool: pool.to_owned(),
            member,
            partition: atomos_engine::disks::drawn().context("the GUIDs of the pools' members")?,
            serial: serial.clone(),
            identification,
            path,
            bytes: admitted.bytes,
            sector: admitted.sector,
            device: admitted.is_device(),
            numbers: admitted.numbers,
            said,
        });
        disks.push(admitted.disk);
    }
    Ok((targets, disks))
}

/// The machine's name typed out, after every disk to be written over is said
/// by name (Q-139) ([`overwritten`]).
fn confirmed(hostname: &str, targets: &[Target], output: &Output) -> Result<(), Error> {
    typed(&overwritten(hostname, targets), hostname, output)
}

/// What installing `hostname` onto `targets` is confirmed by: every disk
/// written over said by its path, what it is and the disk it is installed
/// as; and each that no serial identifies said so, as the disk `--disk`
/// names it alone, with every serial shown of it.
fn overwritten(hostname: &str, targets: &[Target]) -> String {
    use std::fmt::Write as _;
    let disks = targets
        .iter()
        .map(|target| {
            format!(
                "{} ({}), the disk {} of the pool {}",
                target.path.display(),
                target.said,
                target.serial,
                target.pool
            )
        })
        .collect::<Vec<_>>()
        .join("; ");
    let mut question = format!("Everything on {disks} will be overwritten to install {hostname}.");
    for target in targets {
        let serial::Identification::Unidentified { shown } = &target.identification else {
            continue;
        };
        let (path, serial) = (target.path.display(), &target.serial);
        // Written into a string, which cannot fail.
        let _ = if shown.is_empty() {
            write!(
                question,
                " No serial identifies {path}: it is the disk {serial} only as --disk names it."
            )
        } else {
            write!(
                question,
                " No serial identifies {path} as the disk {serial}: it is that disk only as \
                 --disk names it, and {}.",
                shown.join("; ")
            )
        };
    }
    question
}

/// `question` asked, and confirmed by typing the machine's name, `hostname`.
fn typed(question: &str, hostname: &str, output: &Output) -> Result<(), Error> {
    let confirmed = output.suspended(|| atomos_tui::confirm(question, hostname))?;
    if !confirmed {
        anyhow::bail!("not confirmed, and nothing has been written");
    }
    Ok(())
}

/// The disk `laid` written as a raw disk image of its size into a file of
/// atomos's own made anew at `at`, beside the build's cache -- what is
/// written onto a device, from what it was made as: never from what is at
/// its name by then. Whatever was at the name -- a link someone else put
/// there among them -- is taken away, and the file is readable by its
/// owner alone.
#[expect(
    clippy::disallowed_methods,
    reason = "a disk image is made new, its owner's alone at 0600"
)]
pub(crate) fn raw_at(at: &Path, laid: &crate::device::Laid<'_>) -> Result<std::fs::File, Error> {
    use std::os::unix::fs::OpenOptionsExt as _;
    match std::fs::remove_file(at) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("removing {}", at.display()));
        }
    }
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(at)
        .with_context(|| format!("cannot write {}", at.display()))?;
    crate::device::raw_into(&mut file, at, laid)?;
    Ok(file)
}

/// One disk, laid out as `laid`, written through what it was admitted as:
/// a file standing for it, as the file it is; a device as the installer
/// writes one ([`crate::device`]) -- the ranges nothing is written to
/// zeroed by the device, so that nothing of what was on it before is left
/// for a tool to find -- from the image written first beside the build's
/// cache, confirmed already by the machine's name. What was written, open
/// to be read back through.
fn written(
    target: &Target,
    disk: Disk<Device>,
    laid: &crate::device::Laid<'_>,
    beside: &Path,
    output: &Output,
) -> Result<std::fs::File, Error> {
    match disk {
        Disk::Device(device) => device.laid_out((&target.serial, laid), beside, output),
        Disk::FileStandIn(mut file) => {
            crate::device::raw_into(&mut file, &target.path, laid)?;
            Ok(file)
        }
    }
}

/// A fresh machine ID, as `machine-id(5)` writes one: 128 random bits, a
/// version 4 UUID's, in lowercase hexadecimal, and a line break.
fn fresh_machine_id() -> Result<String, Error> {
    let mut bytes = drawn().context("the machine's ID")?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let mut id = hex::encode(bytes);
    id.push('\n');
    Ok(id)
}

/// Sixteen bytes of randomness, for the machine's ID: the policy's (decision
/// 0074).
fn drawn() -> Result<[u8; 16], Error> {
    Ok(atomos_cryptography::random::public_array::<16>()?)
}

/// A size, in gibibytes with a decimal.
fn gibibytes(bytes: u64) -> String {
    let tenths = bytes * 10 / (1 << 30);
    format!("{}.{} GiB", tenths / 10, tenths % 10)
}

#[cfg(test)]
pub(super) mod tests;
