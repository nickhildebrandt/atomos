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

use anyhow::{Context as _, Result};
use atomos_output::{Output, Summary};
use atomos_pools::Machine;

use crate::{Wanted, Where, build, reading, vault};

mod beside;
mod boot_entry;
mod device_path;
pub(crate) mod finished;
mod firmware;

/// Where the disks are named by their serials.
const BY_ID: &str = "/dev/disk/by-id";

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
/// and how large.
struct Target {
    pool: String,
    member: u32,
    /// Drawn at random (Q-370): the machine takes the partition as a member
    /// by the GUID its ESP lists, which nobody may foresee.
    partition: atomos_image::gpt::Guid,
    serial: String,
    path: PathBuf,
    bytes: u64,
    /// The size of its logical sector, which it is laid out in.
    sector: atomos_image::sector::Size,
    device: bool,
    /// The kernel's numbers for what was opened at `path`: nought for a
    /// file.
    numbers: (u32, u32),
}

/// `atomos install`, as the command line asks it: the one machine its
/// configuration names, onto its disks.
///
/// # Errors
///
/// As [`install`], or a configuration that names more than one machine.
pub(crate) fn command(asked: &crate::Command, yes: bool, output: &Output) -> Result<()> {
    let atomos_cli::arguments::Command::Install {
        config,
        settings,
        disks,
        init,
        keyring,
        dyndns,
        node,
        pools,
        update,
        threats,
        ingress,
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
    // The build's files beside what the disks are written from, not in the
    // working directory: what is installed is the disks.
    let name = match place {
        reading::Place::Machine { name, .. } => name.clone(),
        reading::Place::File(file) => file.file_stem().map_or_else(
            || "machine".to_owned(),
            |stem| stem.to_string_lossy().into_owned(),
        ),
    };
    let into = written_beside(cache.as_ref())?.join(name);
    let asked = Where {
        output: Some(&into),
        init: init.as_ref(),
        keyring: keyring.as_ref(),
        dyndns: dyndns.as_ref(),
        node: node.as_ref(),
        pools: pools.as_ref(),
        update: update.as_ref(),
        threats: threats.as_ref(),
        ingress: ingress.as_ref(),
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
    match beside {
        Some(disk) => {
            let machine = self::beside::Machine::this(*for_another_machine);
            let prepared =
                self::beside::prepared(place, &asked, (disk, *sector_size), (yes, &machine))?;
            let built = match given {
                Some(uki) => uki,
                None => image(place, &asked, yes, output)?,
            };
            let spools = written_beside(cache.as_ref())?;
            self::beside::finished(prepared, &built, (yes, &spools), output)
        }
        None => install(
            place,
            &asked,
            (disks, yes, *for_another_machine, *sector_size),
            given.as_deref(),
            output,
        ),
    }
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
) -> Result<PathBuf> {
    let made = build::build(
        place,
        asked,
        crate::Inputs::NOW,
        Wanted::WhatShips,
        (output, &vault::Asking::new(yes)),
        build::Afterwards::Told,
    )?;
    Ok(made.uki)
}

/// Install the machine `place` describes, bound by the settings at
/// `settings`, onto its disks -- found by their serials, or as `named` names
/// them (`<serial>=<path>`) -- from the finished build at `given`, verified
/// already, or one built here; for `another` machine where the command
/// says so, whose hardware is not held to the image here ([`destination`]).
///
/// # Errors
///
/// What stops it, said before anything is written where it can be: a build
/// that fails, a disk not found, too small, or not confirmed -- or what went
/// wrong writing one.
pub(crate) fn install(
    place: &reading::Place,
    asked: &Where<'_>,
    (named, yes, another, files): (&[String], bool, bool, Option<atomos_image::sector::Size>),
    given: Option<&Path>,
    output: &Output,
) -> Result<()> {
    let reading::Place::Machine { project, name, .. } = place else {
        anyhow::bail!(
            "{} is no machine of a project: an installation is of a project's machine",
            place.file().display()
        );
    };
    let (config, _) = reading::assembled(project, name)?;
    // A virtual machine's disk is written into a file by the installer,
    // never installed onto disks (decision 0141): one way for each.
    if config.target.value == atomos_config::schema::Target::Vm {
        anyhow::bail!(
            "{name} is a virtual machine, which is installed onto no disk: its disk is written \
             into a file in its hypervisor's format -- `atomos installer write {name}.qcow2 {}` \
             -- and nothing has been built or written",
            place.file().display()
        );
    }
    let settings_at = asked
        .settings
        .context("an installation is of one machine: --settings names its file")?;
    // Read again by the build, held there to who names the machine.
    let (settings, machine) = crate::machine::installed(settings_at, name)?;
    let named = named_disks(named)?;
    let targets = disks_of(&settings, &named, files)?;
    // Before the build, which takes minutes: a run that would stop to ask,
    // with nobody there to answer, is refused now (§6b).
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
    // With the manifest that proves its version, for a machine that takes
    // updates: copied onto every disk, never signed here (decision 0078).
    let system = slot.in_its_slot();
    let system = atomos_image::disk::System {
        proof: proof_beside(&config, &built, &uki, (system.version, system.proof))?,
        ..system
    };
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
    if targets.iter().any(|target| target.device) && !yes {
        confirmed(&machine, &targets, output)?;
    }
    let beside = written_beside(asked.cache)?;
    for (target, layout) in targets.iter().zip(&layouts) {
        written(target, layout, &beside, output)?;
    }
    read_back(&targets, &uki, &machine, output)?;
    // Last, once every disk holds what it starts (decision 0102).
    let firmware = firmware::Firmware::found(
        Path::new(atomos_init::esp::EFIVARS),
        &atomos_mounts::table().unwrap_or_default(),
    );
    let entries = entries_first(&firmware, &whose, (&layouts, &targets), Path::new(DEVICES));
    output.summary(&installed(&machine, &id, &targets, &entries));
    Ok(())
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
) -> Result<()> {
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
) -> Result<String> {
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

/// The manifest the build at `built` wrote beside its UKI, `uki` -- `proof`,
/// as its system of `version` carries it ([`crate::slot::Slot`]) -- that
/// proves the version, for a machine of `config` that takes
/// updates (decision 0078); nothing for one that takes none. An
/// installation copies it onto every disk beside the UKI and never signs:
/// the machine holds no administrator's key, and root never builds. Held
/// first to what the machine will ask of it -- signed by an administrator
/// the project admits, for this machine and version, naming this UKI's
/// bytes -- so that no disk is written whose start would refuse it.
///
/// # Errors
///
/// None beside the UKI, or one that does not prove it, nothing written.
pub(crate) fn proof_beside<'a>(
    config: &atomos_config::schema::Config,
    built: &Path,
    uki: &[u8],
    (version, proof): (&str, Option<&'a [u8]>),
) -> Result<Option<&'a [u8]>> {
    let Some(published) = &config.published else {
        return Ok(None);
    };
    let path = built.with_extension(crate::placing::PROOF);
    let bytes = proof.ok_or_else(|| {
        anyhow::anyhow!(
            "no {} lies beside {}: the manifest that proves its version -- a machine that \
             takes updates is installed with it beside its UKI (decision 0078), and a build of \
             this atomos writes it there: build the machine again, and nothing has been written",
            path.display(),
            built.display()
        )
    })?;
    atomos_update::proof::proves(
        bytes,
        (version, &path),
        (built, uki),
        &atomos_update::verifier::Ed25519 {
            administrators: &published.administrators,
        },
        (&published.project, &config.name.value),
    )
    .with_context(|| {
        format!(
            "{} does not prove the version of {}, and nothing has been written",
            path.display(),
            built.display()
        )
    })?;
    Ok(Some(bytes))
}

/// Each of `targets` laid out, every one held to what it must hold before
/// any is written.
fn laid_out<'a>(
    config: &atomos_config::schema::Config,
    (uki, beside): (&'a [u8], &'a [atomos_image::fat::File<'a>]),
    system: Option<atomos_image::disk::System<'a>>,
    targets: &[Target],
    hostname: &str,
) -> Result<Vec<atomos_image::disk::Layout<'a>>> {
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

/// Every disk read back (§7): the UKI its ESP holds, where the firmware
/// looks, the one built.
fn read_back(targets: &[Target], uki: &[u8], hostname: &str, output: &Output) -> Result<()> {
    let route = output.route(format!("Install {hostname}"));
    let checking = route.add("Read every disk back");
    route.plan();
    route.run(checking, || {
        for target in targets {
            let read = atomos_image::read::image(&target.path)
                .with_context(|| format!("reading {} back", target.path.display()))?;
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
        summary.row([
            &format!("Pool {}", target.pool),
            &format!(
                "{} ({}), {}",
                target.path.display(),
                target.serial,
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
pub(crate) fn written_beside(cache: Option<&PathBuf>) -> Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt as _;
    let under = match cache {
        Some(cache) => cache.clone(),
        None => crate::default_cache()?,
    };
    let beside = under.join("atomos-install");
    std::fs::create_dir_all(&beside).with_context(|| format!("making {}", beside.display()))?;
    std::fs::set_permissions(&beside, std::fs::Permissions::from_mode(0o700))
        .with_context(|| format!("making {} its own", beside.display()))?;
    Ok(beside)
}

/// The disks `--disk` names, by their serials.
fn named_disks(named: &[String]) -> Result<BTreeMap<String, PathBuf>> {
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

/// Each disk the settings put a pool on, where it is, how large and of
/// which sectors -- a file's `files`, 512 where it is not given: named by
/// `--disk`, or found among the disks attached by its serial.
fn disks_of(
    settings: &atomos_settings::Settings,
    named: &BTreeMap<String, PathBuf>,
    files: Option<atomos_image::sector::Size>,
) -> Result<Vec<Target>> {
    if settings.pools.is_empty() {
        anyhow::bail!(
            "the settings put no pool on a disk: an installation is its disks, each a pool's"
        );
    }
    let mut targets = Vec::new();
    for pool in &settings.pools {
        for (member, serial) in (1..).zip(&pool.disks) {
            let path = match named.get(serial) {
                Some(path) => path.clone(),
                None => found(serial)?,
            };
            let disk = opened(&path, false, files)?;
            targets.push(Target {
                pool: pool.pool.clone(),
                member,
                partition: atomos_engine::disks::drawn()
                    .context("the GUIDs of the pools' members")?,
                serial: serial.clone(),
                path,
                bytes: disk.bytes,
                sector: disk.sector,
                device: disk.device,
                numbers: disk.numbers,
            });
        }
    }
    Ok(targets)
}

/// The disk whose serial is `serial`, among those attached: the one entry of
/// `/dev/disk/by-id` that ends in it and is a whole disk.
fn found(serial: &str) -> Result<PathBuf> {
    let entries = std::fs::read_dir(BY_ID).with_context(|| {
        format!(
            "{BY_ID} cannot be read, so no disk is found by its serial: \
                                 name it with --disk {serial}=<path>"
        )
    })?;
    let mut found: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| {
                    name.ends_with(&format!("_{serial}")) && !name.contains("-part")
                })
        })
        .filter_map(|path| path.canonicalize().ok())
        .collect();
    found.sort();
    found.dedup();
    match found.as_slice() {
        [one] => Ok(one.clone()),
        [] => anyhow::bail!(
            "no disk attached has the serial {serial}: name it with --disk {serial}=<path>"
        ),
        more => anyhow::bail!(
            "{} disks have the serial {serial}: {}",
            more.len(),
            more.iter()
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// A disk as it was opened: every fact of it is the opened file's, never
/// the name's it was reached by -- a link in `/dev/disk/by-id` is named for
/// a serial, and a link named like another device names that other one.
pub(super) struct Opened {
    /// The disk itself.
    pub(super) file: std::fs::File,
    /// How large it is: a device's size, as the kernel says it to a seek to
    /// its end, or a file's length.
    pub(super) bytes: u64,
    /// The size of its logical sector, which it is laid out in: a device's,
    /// as the kernel says it, or what a file is said to stand for.
    pub(super) sector: atomos_image::sector::Size,
    /// Whether it is a block device rather than a file.
    pub(super) device: bool,
    /// Its major and minor numbers, by which `/sys/dev/block` names it:
    /// nought for a file.
    pub(super) numbers: (u32, u32),
}

/// What is at `path` opened, for writing where `write` asks it: a block
/// device, of the sectors the kernel says it has, or a file a pipeline
/// writes for a disk of that size, made that size first, of the sectors
/// `files` says -- 512 where it says none, as a hypervisor's virtual disk
/// answers. Opened without blocking, so that a FIFO at the name is refused
/// rather than waited on; a device and a file read and write the same
/// either way.
pub(super) fn opened(
    path: &Path,
    write: bool,
    files: Option<atomos_image::sector::Size>,
) -> Result<Opened> {
    use std::io::Seek as _;
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _};
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .write(write)
        .custom_flags(atomos_syscall::fs::OFlags::NONBLOCK.bits().cast_signed())
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            anyhow::bail!("{} is not there", path.display())
        }
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "cannot open {} to {}",
                    path.display(),
                    if write { "write it" } else { "read it" }
                )
            });
        }
    };
    let metadata = file
        .metadata()
        .with_context(|| format!("cannot look at {}", path.display()))?;
    let kind = metadata.file_type();
    if !kind.is_block_device() && !kind.is_file() {
        anyhow::bail!("{} is neither a disk nor a file", path.display());
    }
    let bytes = (&file)
        .seek(std::io::SeekFrom::End(0))
        .with_context(|| format!("the size of {}", path.display()))?;
    if kind.is_file() && bytes == 0 {
        anyhow::bail!(
            "{} is an empty file: a file standing for a disk is made the disk's size first",
            path.display()
        );
    }
    // Laid out in its own sectors, which a device says itself (decision
    // 0133): a table in other sectors than the disk's is no table there.
    let sector = crate::device::sector_of_disk(&file, path, (kind.is_block_device(), files))?;
    let rdev = metadata.rdev();
    Ok(Opened {
        file,
        bytes,
        sector,
        device: kind.is_block_device(),
        numbers: (
            atomos_syscall::fs::major(rdev),
            atomos_syscall::fs::minor(rdev),
        ),
    })
}

/// The machine's name typed out, after every disk to be written over is said
/// by name (Q-139).
fn confirmed(hostname: &str, targets: &[Target], output: &Output) -> Result<()> {
    let disks = targets
        .iter()
        .map(|target| {
            format!(
                "{} ({}, {}, for the pool {})",
                target.path.display(),
                target.serial,
                gibibytes(target.bytes),
                target.pool
            )
        })
        .collect::<Vec<_>>()
        .join("; ");
    typed(
        &format!("Everything on {disks} will be overwritten to install {hostname}."),
        hostname,
        output,
    )
}

/// `question` asked, and confirmed by typing the machine's name, `hostname`.
fn typed(question: &str, hostname: &str, output: &Output) -> Result<()> {
    let confirmed = output.suspended(|| atomos_tui::confirm(question, hostname))?;
    if !confirmed {
        anyhow::bail!("not confirmed, and nothing has been written");
    }
    Ok(())
}

/// One disk written as a raw disk image of its size, at `at`: a file of its
/// own, its old contents gone, which is the disk where `--disk` named a
/// file, and what is written onto a device where it is one.
/// What was written, opened to be read: a device is written from it, never
/// from what is at its name by then.
pub(crate) fn raw_at(
    at: &Path,
    laid: &crate::device::Laid<'_>,
    fresh: bool,
) -> Result<std::fs::File> {
    // An image of atomos's own is made anew, refusing whatever is at its
    // name -- a link someone else put there among them -- and readable by its
    // owner alone; a file `--disk` named is the operator's, written over.
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true);
    if fresh {
        use std::os::unix::fs::OpenOptionsExt as _;
        match std::fs::remove_file(at) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("removing {}", at.display()));
            }
        }
        options.create_new(true).mode(0o600);
    } else {
        // Emptied as it is written, not as it is opened.
        options.create(true).truncate(false);
    }
    let mut file = options
        .open(at)
        .with_context(|| format!("cannot write {}", at.display()))?;
    crate::device::raw_into(&mut file, at, laid)?;
    Ok(file)
}

/// One disk written: as a file, where it is one; onto a device as the
/// installer writes one ([`crate::device`]) -- every check made before a
/// byte, and the ranges nothing is written to zeroed by the device, so that
/// nothing of what was on it before is left for a tool to find -- from the
/// image written first beside the build's cache, confirmed already by the
/// machine's name.
fn written(
    target: &Target,
    layout: &atomos_image::disk::Layout<'_>,
    beside: &Path,
    output: &Output,
) -> Result<()> {
    let laid = crate::device::Laid::disk(layout)?;
    if !target.device {
        return raw_at(&target.path, &laid, false).map(drop);
    }
    crate::device::Device::measured(&target.path, (target.numbers, target.bytes), &target.serial)?
        .laid_out((&target.serial, &laid), beside, output)
        .map(drop)
}

/// A fresh machine ID, as `machine-id(5)` writes one: 128 random bits, a
/// version 4 UUID's, in lowercase hexadecimal, and a line break.
fn fresh_machine_id() -> Result<String> {
    let mut bytes = drawn().context("the machine's ID")?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let mut id = hex::encode(bytes);
    id.push('\n');
    Ok(id)
}

/// Sixteen bytes of randomness, for the machine's ID: the policy's (decision
/// 0074).
fn drawn() -> Result<[u8; 16]> {
    Ok(atomos_cryptography::random::public_array::<16>()?)
}

/// A size, in gibibytes with a decimal.
fn gibibytes(bytes: u64) -> String {
    let tenths = bytes * 10 / (1 << 30);
    format!("{}.{} GiB", tenths / 10, tenths % 10)
}

#[cfg(test)]
mod tests {
    use super::{Machine, Target, fresh_machine_id, laid_out, named_disks, raw_at};

    #[test]
    fn a_machine_is_held_to_its_image_before_anything_is_written() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let output = atomos_output::Output::new(false);
        let config = |acknowledged: &str| {
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", acknowledged).expect("parses")
        };
        let built = at.join("gw.efi");
        let needs = atomos_config::requirements::derived(
            &config(""),
            &atomos_config::requirements::Image {
                uki: 40 << 20,
                fixed: atomos_image::disk::BOOT_DISK,
            },
        );
        let record = |requirements: &atomos_hardware::requirements::Requirements| {
            std::fs::write(
                built.with_extension("manifest.json"),
                atomos_engine::manifest::Manifest {
                    requirements: requirements.clone(),
                    ..crate::slot::tests::a_record_of("gw")
                }
                .json(),
            )
            .expect("written");
        };
        let here = super::Destination::This;
        let held = |config: &atomos_config::schema::Config,
                    destination: &super::Destination,
                    machine: &std::path::Path| {
            super::hardware_held(
                config,
                &built,
                (destination, (machine, crate::doctor::tests::processor())),
                &output,
            )
            .map_err(|error| atomos_error::said(error.as_ref()))
        };
        // No record, and one of no requirements: refused, nothing written,
        // whatever machine it is for.
        let machine = at.join("machine");
        let elsewhere = super::Destination::Another("a disk is a file".to_owned());
        let why = held(&config(""), &elsewhere, &machine).expect_err("no record");
        assert!(why.starts_with("before anything is written"), "{why}");
        let why = held(&config(""), &here, &machine).expect_err("no record");
        assert!(why.starts_with("before anything is written"), "{why}");
        std::fs::write(built.with_extension("manifest.json"), "{}").expect("written");
        let why = held(&config(""), &here, &machine).expect_err("no record");
        assert!(
            why.contains("says nothing of what the image needs"),
            "{why}"
        );
        // Four processors recommended, which the machine's one falls short
        // of.
        let needs = atomos_hardware::requirements::Requirements::new(
            &needs.minimum,
            &atomos_hardware::requirements::Level {
                cores: 4,
                ..needs.recommended.clone()
            },
        );
        record(&needs);
        // Disks written for another machine: nothing here to hold it to.
        assert_eq!(held(&config(""), &elsewhere, &machine), Ok(()));
        // Hardware that does not read.
        let why = held(&config(""), &here, &machine).expect_err("unread");
        assert!(why.starts_with("reading this machine's hardware"), "{why}");
        // Eight blocks are a gibibyte, short of the image's minimum.
        crate::doctor::tests::a_machine(&machine, 8);
        let why = held(&config(""), &here, &machine).expect_err("short");
        assert!(
            why.starts_with("this machine does not carry the image, and nothing has been written")
                && why.contains("memory:")
                && why.contains("and the machine has 1024 MiB"),
            "{why}"
        );
        // Enough memory, and fewer processors than recommended: held until
        // the machine's file acknowledges it (decision 0154), and then said,
        // not refused.
        crate::doctor::tests::a_machine(&machine, 32);
        let why = held(&config(""), &here, &machine).expect_err("held");
        assert!(
            why.contains("processors: 4 processors at the recommended"),
            "{why}"
        );
        assert_eq!(
            held(
                &config(
                    "acknowledge:\n  - warning: below-recommended-processors\n    because: a \
                     household's traffic, measured light enough here\n"
                ),
                &here,
                &machine
            ),
            Ok(())
        );
    }

    /// A disk `nvme0n1` of `bytes` under the machine `root`, as the kernel
    /// lays a namespace out beneath its controller, `nvme0`, whose
    /// transport is `transport`: `pcie`, or a fabric's.
    fn an_nvme_disk(root: &std::path::Path, bytes: u64, transport: &str) {
        let controller = root.join("sys/devices/pci0000:00/0000:00:04.0/nvme/nvme0");
        let disk = controller.join("nvme0n1");
        std::fs::create_dir_all(&disk).expect("made");
        let class = root.join("sys/class/nvme");
        std::fs::create_dir_all(&class).expect("made");
        let link = |target: &std::path::Path, at: std::path::PathBuf| {
            let _ = std::fs::remove_file(&at);
            std::os::unix::fs::symlink(target, at).expect("linked");
        };
        link(&class, controller.join("subsystem"));
        link(&controller, disk.join("device"));
        std::fs::write(controller.join("transport"), format!("{transport}\n")).expect("written");
        std::fs::write(disk.join("size"), format!("{}\n", bytes / 512)).expect("written");
        std::fs::write(disk.join("removable"), "0\n").expect("written");
        link(&disk, root.join("sys/block/nvme0n1"));
    }

    /// Verifies: REQ-PLANE-14, REQ-PLANE-15. Technique: boundary-value. Oracle: specification.
    #[test]
    fn a_plane_machine_below_its_floor_is_refused_before_anything_is_written() {
        // Q-513 through decision 0099, by M8.8's mechanism: the machine the
        // project's plane runs on, installed here, is held to 16 GiB and a
        // local NVMe disk of 256 GB -- refused with 8 GiB and no NVMe disk,
        // with 16 GiB and its NVMe disk lent over a fabric, and with an NVMe
        // disk of 255 GB; carried with 16 GiB and 256 GB on PCI Express.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let output = atomos_output::Output::new(false);
        let config = atomos_config::recommended::on(
            "domain: home.arpa\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: \
             10\n",
            "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: provider\n",
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(matches!(
            config.management,
            atomos_config::project::plane::Management::Plane { .. }
        ));
        let built = at.join("gw.efi");
        let needs = atomos_config::requirements::derived(
            &config,
            &atomos_config::requirements::Image {
                uki: 40 << 20,
                fixed: atomos_image::disk::BOOT_DISK,
            },
        );
        std::fs::write(
            built.with_extension("manifest.json"),
            atomos_engine::manifest::Manifest {
                requirements: needs,
                ..crate::slot::tests::a_record_of("gw")
            }
            .json(),
        )
        .expect("written");
        let machine = at.join("machine");
        let held = || {
            super::hardware_held(
                &config,
                &built,
                (
                    &super::Destination::This,
                    (&machine, crate::doctor::tests::processor()),
                ),
                &output,
            )
            .map_err(|error| atomos_error::said(error.as_ref()))
        };
        // Sixty-four blocks of 128 MiB: 8 GiB, its one disk on virtio.
        crate::doctor::tests::a_machine(&machine, 64);
        let why = held().expect_err("8 GiB");
        assert!(
            why.starts_with("this machine does not carry the image, and nothing has been written")
                && why.contains("memory: 16384 MiB at the minimum, and the machine has 8192 MiB")
                && why.contains("NVMe"),
            "{why}"
        );
        crate::doctor::tests::a_machine(&machine, 128);
        // Its one wired port, which the network it serves is on.
        let port = machine.join("sys/class/net/enp1s0");
        std::fs::create_dir_all(port.join("device")).expect("made");
        std::fs::write(port.join("type"), "1\n").expect("written");
        an_nvme_disk(&machine, 256_000_000_000, "tcp");
        let why = held().expect_err("a disk lent over a fabric");
        assert!(why.contains("NVMe") && !why.contains("memory:"), "{why}");
        an_nvme_disk(&machine, 255_000_000_000, "pcie");
        let why = held().expect_err("255 GB");
        assert!(why.contains("NVMe") && !why.contains("memory:"), "{why}");
        an_nvme_disk(&machine, 256_000_000_000, "pcie");
        assert_eq!(held(), Ok(()));
    }

    #[test]
    fn a_machine_is_held_here_only_where_every_disk_is_fixed_in_it() {
        // Decision 0099: what the installer holds to the image is the
        // machine the disks are for, which is this one only where every disk
        // is a device fixed in it and the command does not say otherwise.
        let fixed = (true, None);
        assert_eq!(
            super::destination(false, [fixed, fixed]),
            super::Destination::This
        );
        assert_eq!(super::destination(false, []), super::Destination::This);
        let another = |destination| match destination {
            super::Destination::Another(why) => why,
            super::Destination::This => panic!("held here"),
        };
        assert!(another(super::destination(true, [fixed])).contains("--for-another-machine"));
        assert!(another(super::destination(false, [fixed, (false, None)])).contains("a file"));
        let why = another(super::destination(
            false,
            [fixed, (true, Some("its disk is on USB"))],
        ));
        assert!(
            why.starts_with("its disk is on USB, and a disk anybody can take out is another"),
            "{why}"
        );
        // A stick in this machine's USB port: its hardware never judged, the
        // note saying why and what checks it instead.
        let directory = tempfile::tempdir().expect("a directory");
        let built = directory.path().join("gw.efi");
        std::fs::write(
            built.with_extension("manifest.json"),
            crate::slot::tests::a_record_of("gw").json(),
        )
        .expect("written");
        let config = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("parses");
        let nothing = directory.path().join("no hardware here");
        assert_eq!(
            super::hardware_held(
                &config,
                &built,
                (
                    &super::destination(false, [(true, Some("its disk is on USB"))]),
                    (&nothing, crate::doctor::tests::processor())
                ),
                &atomos_output::Output::new(false),
            )
            .map_err(|error| error.to_string()),
            Ok(())
        );
    }

    #[test]
    fn a_pool_s_disks_are_its_numbered_members_and_exactly_as_many_as_it_declares() {
        // Q-370: the machine creates the pool on exactly the members its
        // configuration says it has, and waits for every one.
        let config = atomos_config::recommended::alone(
            "gw.atomos.yaml",
            "gw",
            "pools:\n  - name: data\n    disks: 2\n    \
             datasets:\n      - name: srv\n        path: /srv\n",
        )
        .expect("parses");
        let target = |member: u32| Target {
            pool: "data".to_owned(),
            member,
            partition: atomos_image::gpt::Guid::from_bytes(super::drawn().expect("drawn")),
            serial: format!("S{member}"),
            path: std::path::PathBuf::from(format!("/srv/images/{member}.raw")),
            // Room for the ESP, both slots and a pool (decision 0061).
            bytes: 64 << 30,
            sector: atomos_image::sector::Size::Bytes512,
            device: false,
            numbers: (0, 0),
        };
        let two = [target(1), target(2)];
        let layouts = laid_out(&config, (b"a uki", &[]), None, &two, "gw").expect("laid out");
        let names: Vec<&str> = layouts
            .iter()
            .map(|layout| layout.data[0].name.as_str())
            .collect();
        assert_eq!(names, ["data:1", "data:2"]);
        // Each member's partition of the GUID drawn for it, none the same:
        // nobody foresees them (Q-370).
        assert_eq!(layouts[0].data[0].guid, two[0].partition);
        assert_eq!(layouts[1].data[0].guid, two[1].partition);
        assert_ne!(two[0].partition, two[1].partition);
        // Every member listed for every disk's ESP, with the GUID its
        // partition is laid out with whatever the ESP holds beside the UKI.
        let guid = |layout: &atomos_image::disk::Layout<'_>| layout.data[0].guid.written();
        assert_eq!(
            super::listed(
                &config,
                (&two, &Machine::this(), std::path::Path::new(super::DEVICES)),
                "gw"
            )
            .expect("listed"),
            format!(
                "data:1 {} internal\ndata:2 {} internal\n",
                guid(&layouts[0]),
                guid(&layouts[1])
            )
        );
        let refused = laid_out(&config, (b"a uki", &[]), None, &two[..1], "gw").expect_err("one");
        assert!(
            refused
                .to_string()
                .contains("give the pool data 1 disk(s), and its configuration says 2"),
            "{}",
            atomos_error::said(refused.as_ref())
        );
    }

    #[test]
    fn a_disk_is_listed_as_carried_as_the_machine_finds_it_carried() {
        // Q-370: a device as the kernel says it is carried -- removable,
        // here, or fixed -- and a file, an image written onto a disk later,
        // as one fixed in the machine.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine {
            block: directory.path().join("sys"),
            dev: directory.path().join("dev"),
            hostid: directory.path().join("hostid"),
            record: directory.path().join("pools.id"),
            members: directory.path().join("members.id"),
        };
        // The kernel's names by the devices' numbers, as /sys/dev/block
        // links them.
        let devices = directory.path().join("devices");
        std::fs::create_dir_all(&devices).expect("made");
        for ((disk, removable), numbers) in [("sdz", "1\n"), ("nvme9n1", "0\n")]
            .into_iter()
            .zip(["8:0", "259:0"])
        {
            std::fs::create_dir_all(machine.block.join(disk)).expect("made");
            std::fs::write(machine.block.join(disk).join("removable"), removable).expect("written");
            std::os::unix::fs::symlink(
                std::path::Path::new("../sys").join(disk),
                devices.join(numbers),
            )
            .expect("linked");
        }
        let target = |numbers: (u32, u32), device: bool| Target {
            pool: "data".to_owned(),
            member: 1,
            partition: atomos_image::gpt::Guid::from_bytes([7; 16]),
            serial: "S1".to_owned(),
            // Reached by a link named for its serial, and by one named like
            // another device: what carries it is the device's, by its
            // numbers, whatever its path says.
            path: machine.dev.join("disk/by-id/usb-Stick_S1"),
            bytes: 64 << 30,
            sector: atomos_image::sector::Size::Bytes512,
            device,
            numbers,
        };
        let carried = |numbers: (u32, u32), device: bool| {
            super::transport_of(&machine, &target(numbers, device), &devices).word()
        };
        assert_eq!(carried((8, 0), true), "external");
        assert_eq!(
            super::external(&machine, (true, (8, 0)), &devices),
            Some("its disk is removable")
        );
        assert_eq!(super::external(&machine, (false, (8, 0)), &devices), None);
        assert_eq!(carried((259, 0), true), "internal");
        assert_eq!(carried((8, 0), false), "internal");
        assert_eq!(
            carried((7, 7), true),
            "internal",
            "numbers the kernel has no name for"
        );
        // Listed external only for a pool whose configuration says so: any
        // other refused before anything is written, as the machine would
        // refuse the member.
        let target = || target((8, 0), true);
        let config = |external: &str| {
            atomos_config::recommended::alone(
                "gw.atomos.yaml",
                "gw",
                &format!(
                    "pools:\n  - name: data\n    disks: 1\n    \
                     mirrored: false\n{external}    datasets:\n      - name: srv\n        \
                     path: /srv\n"
                ),
            )
            .expect("parses")
        };
        let refused = super::listed(&config(""), (&[target()], &machine, &devices), "gw")
            .expect_err("refused");
        assert!(
            refused.to_string().ends_with(
                "usb-Stick_S1 is a disk anybody can take out, and the configuration of the pool data \
                 keeps its members on the machine's own disks, as the machine would hold it to: \
                 install it on a disk fixed in the machine, or say external: true of the pool"
            ),
            "{}", atomos_error::said(refused.as_ref())
        );
        let listed = super::listed(
            &config("    external: true\n"),
            (&[target()], &machine, &devices),
            "gw",
        )
        .expect("listed");
        assert!(listed.ends_with(" external\n"), "{listed}");
    }

    #[test]
    fn an_installation_says_the_machine_its_id_and_each_pool_s_disk() {
        let target = |member: u32, bytes: u64| Target {
            pool: "data".to_owned(),
            member,
            partition: atomos_image::gpt::Guid::from_bytes([0; 16]),
            serial: format!("S{member}"),
            path: std::path::PathBuf::from(format!("/dev/disk{member}")),
            bytes,
            sector: atomos_image::sector::Size::Bytes512,
            device: true,
            numbers: (8, 16 * member),
        };
        let mut expected = atomos_output::Summary::new("Installed");
        expected
            .row(["Machine", "gw"])
            .row(["Machine ID", "0123abcd"])
            .row(["Pool data", "/dev/disk1 (S1), 8.0 GiB"])
            .row(["Pool data", "/dev/disk2 (S2), 1.5 GiB"]);
        // One entry by its disk's path, as the firmware's own Boot0005 names
        // the disk; one in the short form, and why.
        let mut written = expected.clone();
        written.row([
            "Boot entries",
            "Boot0003, Boot0000: systemd-boot at each disk's EFI/BOOT/BOOTX64.EFI, first in this \
             machine's boot order and handed no load options; Boot0003: it names the disk as the \
             firmware's own entry Boot0005 does; Boot0000: it names the ESP's partition alone, \
             the short form, which HP's firmware deletes at its next start (decision 0102) -- \
             the firmware's path to the disk is not named here: its disk hangs off no PCI root \
             bridge",
        ]);
        let targets = [target(1, 8 << 30), target(2, 3 << 29)];
        let entry = |number, named: Result<u16, &str>| super::Written {
            number,
            named: named.map_err(str::to_owned),
        };
        assert_eq!(
            super::installed(
                "gw",
                "0123abcd\n",
                &targets,
                &Ok(vec![
                    entry(3, Ok(5)),
                    entry(0, Err("its disk hangs off no PCI root bridge"))
                ])
            ),
            written
        );
        expected.row([
            "Boot entries",
            "none written -- this machine was not started by UEFI: the firmware starts each disk \
             by its fallback path, EFI/BOOT/BOOTX64.EFI",
        ]);
        assert_eq!(
            super::installed(
                "gw",
                "0123abcd\n",
                &targets,
                &Err("this machine was not started by UEFI".to_owned())
            ),
            expected
        );
    }

    #[test]
    fn each_disk_of_its_own_is_given_a_boot_entry_first_and_with_no_load_options() {
        // Decision 0102: every disk of this machine's own installation named
        // first in its boot order, the first disk first, by an entry for the
        // systemd-boot at its fallback path that hands it nothing, by the
        // disk's path as the firmware names it where the kernel shows it.
        use atomos_image::boot_order::{self, VENDOR};
        use atomos_image::load_option::{FALLBACK, HardDrive, LoadOption, Node};

        use super::firmware::Firmware;

        let directory = tempfile::tempdir().expect("a directory");
        let efivars = directory.path().join("efivars");
        std::fs::create_dir(&efivars).expect("made");
        let variable = |name: &str, value: &[u8]| {
            let mut whole = 7u32.to_le_bytes().to_vec();
            whole.extend(value);
            std::fs::write(efivars.join(format!("{name}-{VENDOR}")), whole).expect("written");
        };
        let read = |name: &str| {
            std::fs::read(efivars.join(format!("{name}-{VENDOR}")))
                .ok()
                .map(|held| held[4..].to_vec())
        };
        // The firmware's own entry for the first disk, the disk's path and
        // no more, marked as EDK2's boot manager marks the entries it makes,
        // first in the order.
        let (first, sectors) =
            atomos_image::disk::place(&[], atomos_image::sector::Size::Bytes512).esp;
        let theirs = LoadOption {
            attributes: atomos_image::load_option::ACTIVE,
            description: "Disk 1".to_owned(),
            path: vec![Node::pci_root(0), Node::pci(4, 0)],
            beyond: Vec::new(),
            optional: atomos_image::load_option::MADE_BY_THE_FIRMWARE.to_vec(),
        };
        variable("Boot0000", &theirs.bytes().expect("small"));
        variable("BootOrder", &boot_order::bytes(&[0]));
        let layouts = [layout(1), layout(2)];
        // The first disk a virtio disk the kernel shows, the second one it
        // does not: the first named by its path, which the firmware's entry
        // confirms, the second by its partition alone (decision 0102).
        let sysfs = directory.path().join("sys");
        let disk = sysfs.join("devices/pci0000:00/0000:00:04.0/virtio1/block/vda");
        std::fs::create_dir_all(&disk).expect("made");
        std::fs::create_dir_all(sysfs.join("devices/pci0000:00/firmware_node")).expect("made");
        std::fs::write(sysfs.join("devices/pci0000:00/firmware_node/uid"), "0\n").expect("written");
        let devices = sysfs.join("dev/block");
        std::fs::create_dir_all(&devices).expect("made");
        std::os::unix::fs::symlink(&disk, devices.join("254:0")).expect("linked");
        let targets = [on((254, 0)), on((254, 16))];
        let disks = (&layouts[..], &targets[..]);
        let entries = |firmware: &Firmware, whose: &super::Destination| {
            super::entries_first(firmware, whose, disks, &devices)
        };
        let written = entries(
            &Firmware::Variables(efivars.clone()),
            &super::Destination::This,
        )
        .expect("written");
        let unnamed = format!(
            "the kernel shows no device at {} (No such file or directory (os error 2))",
            devices.join("254:16").display()
        );
        assert_eq!(
            written,
            vec![
                super::Written {
                    number: 1,
                    named: Ok(0)
                },
                super::Written {
                    number: 2,
                    named: Err(unnamed.clone())
                }
            ]
        );
        let ours = |disk: &[Node], last: u8| {
            LoadOption::atomos(
                disk,
                HardDrive::of_a_gpt(1, esp(last), first, sectors),
                FALLBACK,
            )
            .bytes()
            .expect("small")
        };
        // The firmware's entry as it was; atomos's beside it, the first
        // disk's by its path, first.
        assert_eq!(read("Boot0000"), Some(theirs.bytes().expect("small")));
        assert_eq!(
            read("Boot0001"),
            Some(ours(&[Node::pci_root(0), Node::pci(4, 0)], 1))
        );
        assert_eq!(read("Boot0002"), Some(ours(&[], 2)));
        assert_eq!(read("BootOrder"), Some(boot_order::bytes(&[1, 2, 0])));
        // Again: the same entries taken again, nothing written -- the
        // variables made read-only, so that any write would fail.
        for name in ["Boot0001", "Boot0002", "BootOrder"] {
            std::fs::set_permissions(
                efivars.join(format!("{name}-{VENDOR}")),
                std::os::unix::fs::PermissionsExt::from_mode(0o444),
            )
            .expect("a mode");
        }
        let again = entries(
            &Firmware::Variables(efivars.clone()),
            &super::Destination::This,
        );
        assert_eq!(again, Ok(written));
        assert_eq!(read("BootOrder"), Some(boot_order::bytes(&[1, 2, 0])));
    }

    /// The ESP whose unique GUID is all `last`.
    fn esp(last: u8) -> atomos_image::gpt::Guid {
        atomos_image::gpt::Guid::from_bytes([last; 16])
    }

    /// A disk of atomos's own whose ESP is [`esp`] `last`, as laid out.
    fn layout(last: u8) -> atomos_image::disk::Layout<'static> {
        atomos_image::disk::Layout {
            sector: atomos_image::sector::Size::Bytes512,
            guid: esp(9),
            esp: esp(last),
            uki: b"",
            beside: &[],
            system: None,
            data: Vec::new(),
            whole: None,
        }
    }

    /// A disk of a pool, the device the kernel numbers `numbers`.
    fn on(numbers: (u32, u32)) -> super::Target {
        super::Target {
            pool: "data".to_owned(),
            member: 1,
            partition: esp(0),
            serial: "S".to_owned(),
            path: std::path::PathBuf::from("/dev/vda"),
            bytes: 1 << 30,
            sector: atomos_image::sector::Size::Bytes512,
            device: true,
            numbers,
        }
    }

    #[test]
    fn where_no_boot_entry_can_be_written_why_is_said_and_none_stays() {
        // Another's firmware, or one this machine cannot write, given none
        // and said; a boot order that is no list, the entry written before
        // it taken back, said.
        use atomos_image::boot_order::VENDOR;

        use super::firmware::Firmware;

        let directory = tempfile::tempdir().expect("a directory");
        let efivars = directory.path().join("efivars");
        std::fs::create_dir(&efivars).expect("made");
        let devices = directory.path().join("devices");
        let (layouts, targets) = ([layout(3)], [on((254, 16))]);
        let entries = |firmware: &Firmware, whose: &super::Destination| {
            super::entries_first(firmware, whose, (&layouts, &targets), &devices)
        };
        // Where none is written, why.
        for (firmware, whose, why) in [
            (
                Firmware::Absent,
                super::Destination::This,
                "this machine was not started by UEFI".to_owned(),
            ),
            (
                Firmware::Unmounted(efivars.clone()),
                super::Destination::This,
                format!(
                    "this machine's firmware variables are not mounted at {}",
                    efivars.display()
                ),
            ),
            (
                Firmware::Variables(efivars.clone()),
                super::Destination::Another("a disk is a file".to_owned()),
                "a disk is a file".to_owned(),
            ),
        ] {
            assert_eq!(entries(&firmware, &whose), Err(why));
        }
        // A boot order that is no list: the entry written before it taken
        // back, said.
        let mut order = 7u32.to_le_bytes().to_vec();
        order.extend([1, 0, 2]);
        std::fs::write(efivars.join(format!("BootOrder-{VENDOR}")), order).expect("written");
        let why = entries(
            &Firmware::Variables(efivars.clone()),
            &super::Destination::This,
        )
        .expect_err("no list");
        assert!(
            why.starts_with("writing them failed (")
                && why.ends_with("every one written was taken back"),
            "{why}"
        );
        assert!(
            !efivars.join(format!("Boot0000-{VENDOR}")).exists(),
            "an entry stayed"
        );
        // Variables that cannot be read: none written, said.
        let why = entries(
            &Firmware::Variables(directory.path().join("missing")),
            &super::Destination::This,
        )
        .expect_err("unreadable");
        assert!(
            why.starts_with("writing them failed (reading the firmware's variables in "),
            "{why}"
        );
        // And where taking back failed too, what did not go back.
        let error = anyhow::anyhow!("the variable is immutable");
        assert_eq!(
            super::not_written(&error, &["taking Boot0002 away again: busy".to_owned()]),
            "writing them failed (the variable is immutable), and taking back what was written \
             failed too (taking Boot0002 away again: busy)"
        );
    }

    #[test]
    fn the_build_s_manifest_is_copied_only_where_it_proves_the_uki_installed() {
        // Decision 0078: a machine that takes updates is installed with the
        // manifest its build signed, held to the UKI before a byte is
        // written; a machine that takes none, with none.
        let directory = tempfile::tempdir().expect("a directory");
        let built = directory.path().join("gw.efi");
        // A UKI whose command line names the root hash its manifest does.
        let uki = crate::slot::tests::a_uki_of(
            atomos_image::uki::Section::Cmdline,
            &format!("roothash={}", hex::encode([3; 32])),
        );
        let key = atomos_vault::administrator::PrivateKey::generate().expect("a key");
        let nick = atomos_vault::administrator::Administrator {
            name: "nick".to_owned(),
            key: key.public().expect("public"),
            created: "2026-12-01".parse().expect("a day"),
            expires: "2027-12-01".parse().expect("a day"),
        };
        let mut config =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
        let version = "20261214T0517Z";
        // The system for its slot A as `crate::slot::Slot` reads it from
        // beside the UKI, with the manifest there or without it.
        let slot = |proof: Option<&'static [u8]>| (version, proof);
        // A machine that takes none is installed with none, whatever lies
        // beside its UKI.
        assert_eq!(
            super::proof_beside(&config, &built, &uki, slot(Some(b"stale"))).expect("none asked"),
            None
        );
        config.published = Some(atomos_config::schema::update::Published {
            project: "office".to_owned(),
            at: atomos_config::error::Location { line: 1, column: 1 },
            administrators: vec![nick],
            recovery: None,
            brake: atomos_brake::limits::Limits::default(),
        });
        // None beside it: refused, naming where it was looked for.
        let missing = super::proof_beside(&config, &built, &uki, slot(None)).expect_err("none");
        assert!(
            atomos_error::said(missing.as_ref()).starts_with(&format!(
                "no {} lies beside {}: the manifest that proves its version",
                directory.path().join("gw.update-manifest").display(),
                built.display()
            )),
            "{}",
            atomos_error::said(missing.as_ref())
        );
        let held = |bytes: &[u8]| atomos_update::manifest::Held {
            bytes: bytes.len() as u64,
            sha256: atomos_cryptography::digest::sha256(bytes),
        };
        let signed = atomos_update::proof::of_a_build(
            ("office", "gw"),
            version,
            [3; 32],
            (
                [held(b"system"), held(b"verity"), held(&uki)],
                atomos_hardware::requirements::Requirements::default(),
            ),
            &crate::proof::declared(config.published.as_ref().expect("published")),
            "2026-12-14".parse().expect("a day"),
        )
        .signed(&key)
        .expect("signed");
        let signed = signed.into_bytes();
        let proven = (version, Some(signed.as_slice()));
        assert_eq!(
            super::proof_beside(&config, &built, &uki, proven).expect("proven"),
            Some(signed.as_slice())
        );
        // Beside another UKI: refused, nothing written.
        let other =
            super::proof_beside(&config, &built, b"MZ, another", proven).expect_err("another UKI");
        assert!(
            atomos_error::said(other.as_ref()).starts_with(&format!(
                "{} does not prove the version of {}, and nothing has been written: the UKI",
                directory.path().join("gw.update-manifest").display(),
                built.display()
            )),
            "{}",
            atomos_error::said(other.as_ref())
        );
    }

    #[test]
    fn an_image_is_no_machine_to_install_and_is_said_so_before_anything_is_built() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        std::fs::write(
            at.join(atomos_config::project::FILE),
            "name: x\nsites:\n  - name: here\n    timezone: UTC\n    people: 4\nmachines:\n  - name: gw\n    \
             instances: one\n",
        )
        .expect("a project");
        let image = at.join("image.qcow2");
        std::fs::write(&image, b"QFI\xfb\0\0\0\x03").expect("an image");
        let mut asked = atomos_cli::arguments::Command::Install {
            config: Some(image.clone()),
            settings: at.join("machine.yaml"),
            disks: Vec::new(),
            init: None,
            keyring: None,
            dyndns: None,
            node: None,
            pools: None,
            update: None,
            threats: None,
            ingress: None,
            manual: None,
            desktop: None,
            cache: Some(at.join("cache")),
            keys: None,
            beside: None,
            for_another_machine: false,
            image: None,
            sector_size: None,
        };
        let refused = super::command(&asked, true, &atomos_output::Output::new(false))
            .expect_err("no machine");
        assert!(
            refused.to_string().ends_with(
                "is no machine of a project: an installation is of a \
                 project's machine"
            ),
            "{}",
            atomos_error::said(refused.as_ref())
        );
        // A virtual machine of a project: its disk is the installer's to
        // write into a file, and nothing is built (decision 0141).
        std::fs::write(at.join("gw.atomos.yaml"), "target: vm\n").expect("a machine");
        atomos_config::recommended::write(at).expect("its choices written");
        let atomos_cli::arguments::Command::Install { config, .. } = &mut asked else {
            unreachable!("an installation asked");
        };
        *config = Some(at.join("gw.atomos.yaml"));
        let refused = atomos_error::said(
            super::command(&asked, true, &atomos_output::Output::new(false))
                .expect_err("a virtual machine")
                .as_ref(),
        );
        assert!(
            refused.contains("gw is a virtual machine, which is installed onto no disk")
                && refused.contains("atomos installer write gw.qcow2")
                && refused.contains("nothing has been built or written"),
            "{refused}"
        );
        assert!(!at.join("gw.efi").exists(), "nothing built");
        // Asked for another command, it says so.
        let other = atomos_cli::arguments::Command::Completions {
            shell: atomos_cli::arguments::ShellName::Bash,
        };
        assert!(super::command(&other, true, &atomos_output::Output::new(false)).is_err());
    }

    #[test]
    fn a_disk_written_as_a_file_is_read_back_and_one_with_another_uki_is_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let uki = vec![0xAB; 4096];
        let layout = atomos_image::disk::Layout {
            sector: atomos_image::sector::Size::Bytes512,
            guid: atomos_image::gpt::Guid::from_bytes([1; 16]),
            esp: atomos_image::gpt::Guid::from_bytes([2; 16]),
            uki: &uki,
            beside: &[],
            system: None,
            data: Vec::new(),
            whole: None,
        };
        let bytes = atomos_image::disk::lay_out(&layout)
            .expect("laid out")
            .bytes();
        let target = Target {
            pool: "data".to_owned(),
            member: 1,
            partition: atomos_image::gpt::Guid::from_bytes([3; 16]),
            serial: "S1".to_owned(),
            path: directory.path().join("disk.raw"),
            bytes,
            sector: atomos_image::sector::Size::Bytes512,
            device: false,
            numbers: (0, 0),
        };
        let output = atomos_output::Output::new(false);
        super::written(&target, &layout, directory.path(), &output).expect("written");
        let targets = [target];
        super::read_back(&targets, &uki, "gw", &output).expect("the UKI built");
        let other = super::read_back(&targets, b"another", "gw", &output).expect_err("another");
        assert!(
            other.to_string().contains("does not start what was built"),
            "{}",
            atomos_error::said(other.as_ref())
        );
    }

    #[test]
    fn an_installation_beside_another_system_is_refused_before_its_build_where_its_disk_is_not_there()
     {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        std::fs::write(
            at.join(atomos_config::project::FILE),
            "name: x\nsites:\n  - name: here\n    timezone: UTC\n    people: 4\nmachines:\n  - name: gw\n    \
             instances: one\n",
        )
        .expect("a project");
        std::fs::write(
            at.join("gw.atomos.yaml"),
            "users:\n  - name: nick\n    service: false\n",
        )
        .expect("a machine");
        atomos_config::recommended::write(at).expect("its choices written");
        std::fs::write(at.join("gw.settings.yaml"), "hostname: gw\n").expect("settings");
        let asked = atomos_cli::arguments::Command::Install {
            config: Some(at.join("gw.atomos.yaml")),
            settings: at.join("gw.settings.yaml"),
            disks: Vec::new(),
            init: None,
            keyring: None,
            dyndns: None,
            node: None,
            pools: None,
            update: None,
            threats: None,
            ingress: None,
            manual: None,
            desktop: None,
            cache: Some(at.join("cache")),
            keys: None,
            beside: Some(at.join("missing.raw")),
            for_another_machine: false,
            image: None,
            sector_size: None,
        };
        let refused =
            super::command(&asked, true, &atomos_output::Output::new(false)).expect_err("no disk");
        assert!(
            refused.to_string().contains("is not there"),
            "{}",
            atomos_error::said(refused.as_ref())
        );
    }

    /// The files of the project a finished build is installed from, each by
    /// its name, and its text.
    const FINISHED: [(&str, &str); 5] = [
        (
            atomos_config::project::FILE,
            "name: x\nsites:\n  - name: here\n    timezone: UTC\n    people: 4\nmachines:\n  - name: gw\n    \
             instances: one\n  - name: laptop\n    instances: one\n",
        ),
        (
            "gw.atomos.yaml",
            "pools:\n  - name: data\n    disks: 1\n    mirrored: false\n    datasets:\n      \
             - name: srv\n        path: /srv\n",
        ),
        (
            "gw.settings.yaml",
            "hostname: gw\npools:\n  - pool: data\n    disks: [S1]\n",
        ),
        (
            "laptop.atomos.yaml",
            "users:\n  - name: nick\n    service: false\n",
        ),
        ("laptop.settings.yaml", "hostname: laptop\n"),
    ];

    #[test]
    fn a_finished_build_is_installed_as_it_was_built_and_nothing_is_built() {
        // Root's way: built beforehand by its owner, installed by --image,
        // onto a disk of its own and beside another system.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        for (file, text) in FINISHED {
            std::fs::write(at.join(file), text).expect("written");
        }
        atomos_config::recommended::write(at).expect("its choices written");
        let image = vec![7; 3 * atomos_image::verity::BLOCK];
        let held = atomos_image::verity::write(&image, [1; 32], [2; 16]).expect("held");
        let uki = crate::slot::tests::a_uki_of(
            atomos_image::uki::Section::Cmdline,
            &held.verity.cmdline(),
        );
        let system = [
            image.as_slice(),
            held.partition.as_slice(),
            b"MZ, systemd-boot".as_slice(),
        ];
        let disk = at.join("disk.raw");
        std::fs::File::create(&disk)
            .and_then(|file| file.set_len(64 << 30))
            .expect("a disk");
        let keys = at.join("keys");
        std::fs::create_dir_all(&keys).expect("made");
        let asked =
            |name: &str,
             image: std::path::PathBuf,
             (disks, beside): (Vec<String>, Option<std::path::PathBuf>)| {
                atomos_cli::arguments::Command::Install {
                    config: Some(at.join(format!("{name}.atomos.yaml"))),
                    settings: at.join(format!("{name}.settings.yaml")),
                    disks,
                    init: None,
                    keyring: None,
                    dyndns: None,
                    node: None,
                    pools: None,
                    update: None,
                    threats: None,
                    ingress: None,
                    manual: None,
                    desktop: None,
                    cache: Some(at.join("cache")),
                    keys: Some(keys.clone()),
                    beside,
                    for_another_machine: false,
                    image: Some(image),
                    sector_size: None,
                }
            };
        let output = atomos_output::Output::new(false);
        let installed = |name: &str, image, disks| {
            super::command(&asked(name, image, disks), true, &output)
                .map_err(|error| atomos_error::said(error.as_ref()))
        };
        let gw = super::finished::tests::a_build(
            at,
            ("gw", "gw"),
            (&uki, system),
            crate::slot::tests::RECORDED,
        );
        let onto = || (vec![format!("S1={}", disk.display())], None);
        // A build whose record says nothing of what it needs of a machine:
        // refused before the disk is written.
        let record = gw.with_extension("manifest.json");
        let kept = std::fs::read_to_string(&record).expect("the record");
        let mut without: serde_json::Value = serde_json::from_str(&kept).expect("JSON");
        if let Some(fields) = without.as_object_mut() {
            fields.remove("requirements");
        }
        std::fs::write(&record, without.to_string()).expect("written");
        let why = installed("gw", gw.clone(), onto()).expect_err("no requirements");
        assert!(
            why.contains("says nothing of what the image needs"),
            "{why}"
        );
        std::fs::write(&record, kept).expect("restored");
        installed("gw", gw, onto()).expect("installed onto its disk");
        assert_eq!(atomos_image::read::image(&disk).expect("read").uki, uki);
        let beside = at.join("beside.raw");
        super::beside::tests::a_disk_beside_another_system(&beside, &[], "Basic data partition");
        let laptop = super::finished::tests::a_build(
            at,
            ("laptop", "laptop"),
            (&uki, system),
            crate::slot::tests::RECORDED,
        );
        installed("laptop", laptop, (Vec::new(), Some(beside))).expect("installed beside");
    }

    #[test]
    fn a_disk_reached_by_a_link_is_measured_as_what_it_opens_never_by_the_link_s_name() {
        // QA's install --beside /dev/disk/by-id/usb-...: the size read by the
        // link's name, which names no device -- or, named like one, another.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let stand_in = at.join("stand-in.raw");
        std::fs::File::create(&stand_in)
            .and_then(|file| file.set_len(3 << 20))
            .expect("a disk");
        let by_id = at.join("disk/by-id");
        std::fs::create_dir_all(&by_id).expect("made");
        for name in [
            "usb-SanDisk_Extreme_55AE_323334-0:0",
            "sda",
            "nvme0n1",
            "dm-0",
        ] {
            let link = by_id.join(name);
            std::os::unix::fs::symlink(&stand_in, &link).expect("a link");
            let opened = super::opened(&link, false, None).expect("opened");
            assert_eq!(opened.bytes, 3 << 20, "{name}");
            assert!(!opened.device, "{name}");
            assert_eq!(opened.numbers, (0, 0), "{name}");
        }
        // A file stands for a disk of 512-byte sectors, or of the sectors
        // --sector-size says (decision 0133).
        assert_eq!(
            super::opened(&stand_in, false, None)
                .expect("opened")
                .sector,
            atomos_image::sector::Size::Bytes512
        );
        assert_eq!(
            super::opened(
                &stand_in,
                false,
                Some(atomos_image::sector::Size::Bytes4096)
            )
            .expect("opened")
            .sector,
            atomos_image::sector::Size::Bytes4096
        );
        // What is not there, empty, no disk or file, or not to be written.
        let refused = |path: &std::path::Path, write: bool| {
            format!(
                "{:#}",
                super::opened(path, write, None).err().expect("refused")
            )
        };
        assert!(refused(&at.join("missing"), false).ends_with("missing is not there"));
        let empty = at.join("empty.raw");
        std::fs::write(&empty, b"").expect("written");
        assert!(refused(&empty, false).contains("is an empty file"));
        assert!(refused(at, false).contains("is neither a disk nor a file"));
        let fifo = at.join("fifo");
        atomos_syscall::fs::mknodat(
            atomos_syscall::fs::CWD,
            &fifo,
            atomos_syscall::fs::FileType::Fifo,
            atomos_syscall::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .expect("a FIFO");
        assert!(
            refused(&fifo, false).contains("is neither a disk nor a file"),
            "not waited on"
        );
        let fixed = at.join("fixed.raw");
        std::fs::write(&fixed, b"x").expect("written");
        std::fs::set_permissions(&fixed, std::os::unix::fs::PermissionsExt::from_mode(0o444))
            .expect("read-only");
        assert!(refused(&fixed, true).contains("cannot open"));
        assert!(refused(&fixed, true).contains("to write it"));
        std::fs::set_permissions(&fixed, std::os::unix::fs::PermissionsExt::from_mode(0o000))
            .expect("unreadable");
        assert!(refused(&fixed, false).contains("to read it"));
    }

    #[test]
    fn a_disk_is_named_by_its_serial_and_its_path_and_once() {
        let named =
            named_disks(&["S1=/tmp/a".to_owned(), "S2=/dev/sdb".to_owned()]).expect("named");
        assert_eq!(named["S1"], std::path::PathBuf::from("/tmp/a"));
        for wrong in ["S1", "=/tmp/a", "S1="] {
            assert!(named_disks(&[wrong.to_owned()]).is_err(), "{wrong}");
        }
        let twice = named_disks(&["S1=/a".to_owned(), "S1=/b".to_owned()]).expect_err("twice");
        assert!(
            twice.to_string().contains("twice"),
            "{}",
            atomos_error::said(twice.as_ref())
        );
    }

    #[test]
    fn a_machine_id_is_as_machine_id_5_writes_one() {
        let id = fresh_machine_id().expect("an ID");
        let digits = id.trim_end();
        assert_eq!(digits.len(), 32);
        assert!(id.ends_with('\n'));
        assert!(
            digits
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        );
        assert_eq!(&digits[12..13], "4", "a version 4 UUID's");
        assert_ne!(fresh_machine_id().expect("another"), id);
    }

    #[test]
    fn an_image_of_its_own_is_made_anew_and_never_through_a_link_someone_left() {
        // Root writes it on its way onto a device: a link at its name to a
        // file of somebody's is taken away, and the file left as it was.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-install-raw-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        let theirs = at.join("theirs");
        std::fs::write(&theirs, b"not to be written over").expect("written");
        let image = at.join("install-S1.raw");
        std::os::unix::fs::symlink(&theirs, &image).expect("a link");
        let uki = vec![0xAB; 4096];
        let layout = atomos_image::disk::Layout {
            sector: atomos_image::sector::Size::Bytes512,
            guid: atomos_image::gpt::Guid::from_bytes([1; 16]),
            esp: atomos_image::gpt::Guid::from_bytes([2; 16]),
            uki: &uki,
            beside: &[],
            system: None,
            data: Vec::new(),
            whole: None,
        };
        let laid = crate::device::Laid::disk(&layout).expect("laid out");
        let bytes = laid.bytes();
        raw_at(&image, &laid, true).expect("written");
        assert_eq!(
            std::fs::read(&theirs).expect("theirs"),
            b"not to be written over"
        );
        let written = std::fs::symlink_metadata(&image).expect("there");
        assert!(written.is_file(), "a file of its own, not the link");
        assert_eq!(written.len(), bytes);
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&written.permissions()) & 0o777,
            0o600
        );
        // At a name nothing is at, made; at a directory, refused; somewhere
        // nothing can be made, said.
        raw_at(&at.join("install-S2.raw"), &laid, true).expect("made");
        std::fs::create_dir(at.join("install-S3.raw")).expect("a directory");
        let directory = raw_at(&at.join("install-S3.raw"), &laid, true).expect_err("a directory");
        assert!(
            atomos_error::said(directory.as_ref()).starts_with("removing "),
            "{}",
            atomos_error::said(directory.as_ref())
        );
        let nowhere = raw_at(&at.join("gone/disk.raw"), &laid, false).expect_err("no directory");
        assert!(
            atomos_error::said(nowhere.as_ref()).starts_with("cannot write "),
            "{}",
            atomos_error::said(nowhere.as_ref())
        );
    }

    /// The settings of the gateway `gw`: its private network on a bond of
    /// two sockets, its uplink on a socket of its own named by its slot.
    fn wired() -> atomos_settings::Settings {
        atomos_settings::Settings::read(
            "hostname: gw\nbonds:\n  - name: trunk\n    sockets: [a4:bb:6d:00:1f:02, \
             a4:bb:6d:00:1f:03]\nnetworks:\n  - network: private\n    socket: trunk\n    \
             tagged: false\n  - network: guests\n    socket: trunk\n    tagged: true\n  - \
             network: uplink\n    socket: pci-0000:04:00.0\n    tagged: false\n",
        )
        .expect("settings")
    }

    /// A machine's root at `root` with the network interfaces `interfaces`:
    /// each its name, its hardware address and the PCI slot of its device.
    fn a_root_with(root: &std::path::Path, interfaces: &[(&str, &str, &str)]) {
        for (name, address, slot) in interfaces {
            let at = root.join("sys/class/net").join(name);
            std::fs::create_dir_all(&at).expect("made");
            std::fs::write(at.join("address"), format!("{address}\n")).expect("written");
            let device = root.join("sys/devices/pci0000:00").join(slot);
            std::fs::create_dir_all(&device).expect("made");
            std::os::unix::fs::symlink(&device, at.join("device")).expect("a link");
        }
        // An interface of no device, as the loopback is.
        let lo = root.join("sys/class/net/lo");
        std::fs::create_dir_all(&lo).expect("made");
        std::fs::write(lo.join("address"), "00:00:00:00:00:00\n").expect("written");
    }

    #[test]
    fn a_selection_that_is_not_this_machine_s_is_said_not_detected_with_what_to_check() {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        let settings = wired();
        // A bond's sockets each, then a socket of its own, each once.
        assert_eq!(
            super::sockets_named(&settings),
            ["a4:bb:6d:00:1f:02", "a4:bb:6d:00:1f:03", "pci-0000:04:00.0"]
        );
        // On the machine itself, every socket there, its disks fixed in it:
        // nothing to say.
        a_root_with(
            root,
            &[
                ("enp3s0f0", "a4:bb:6d:00:1f:02", "0000:03:00.0"),
                ("enp3s0f1", "a4:bb:6d:00:1f:03", "0000:03:00.1"),
                ("enp4s0", "02:00:00:00:00:04", "0000:04:00.0"),
            ],
        );
        assert_eq!(
            super::sockets_here(root),
            [
                "00:00:00:00:00:00",
                "02:00:00:00:00:04",
                "a4:bb:6d:00:1f:02",
                "a4:bb:6d:00:1f:03",
                "pci-0000:03:00.0",
                "pci-0000:03:00.1",
                "pci-0000:04:00.0",
            ]
            .map(str::to_owned)
            .into()
        );
        assert!(
            super::selection_not_detected(&settings, &super::Destination::This, root).is_none()
        );
        // For another machine: said, with why and what to check there.
        let another = super::Destination::Another("a disk is a file".to_owned());
        let warning =
            super::selection_not_detected(&settings, &another, root).expect("said for another");
        assert_eq!(warning.entry.id, "hardware-selection-not-detected");
        assert_eq!(
            warning.text,
            "the hardware selection -- which socket each network is on, which disk each pool is \
             -- is gw's, as its settings name it, and was NOT DETECTED on the machine installing \
             it: the disks are for another machine: a disk is a file. Before the disks go into \
             gw and it first starts, check on gw that each socket the settings name -- \
             a4:bb:6d:00:1f:02, a4:bb:6d:00:1f:03, pci-0000:04:00.0 -- is there and that each \
             pool's disk is the one its serial names: a network bound to a socket the machine \
             does not have does not come up. `atomos doctor` on gw says whether it carries the \
             image; installed on gw itself, the selection is detected"
        );
        // On a machine without them -- the build PC -- said, naming those
        // not there, even for disks fixed in it.
        let elsewhere = directory.path().join("build-pc");
        a_root_with(&elsewhere, &[("eno1", "02:00:00:00:00:09", "0000:00:1f.6")]);
        let warning = super::selection_not_detected(&settings, &another, &elsewhere)
            .expect("said on the build PC");
        assert!(
            warning.text.contains(
                "the disks are for another machine: a disk is a file; and the sockets \
                 a4:bb:6d:00:1f:02, a4:bb:6d:00:1f:03, pci-0000:04:00.0 are not on this machine"
            ),
            "{}",
            warning.text
        );
        assert!(
            super::selection_not_detected(&settings, &super::Destination::This, &elsewhere)
                .expect("said")
                .text
                .contains("NOT DETECTED on the machine installing it: the sockets"),
        );
        // Settings that bind no network: said for another machine, nothing
        // to check of sockets; nothing on the machine itself.
        let unwired = atomos_settings::Settings::read("hostname: box\n").expect("settings");
        let warning = super::selection_not_detected(&unwired, &another, &elsewhere)
            .expect("said for another");
        assert!(
            warning
                .text
                .contains("check on box that each pool's disk is the one its serial names"),
            "{}",
            warning.text
        );
        assert!(
            super::selection_not_detected(&unwired, &super::Destination::This, &elsewhere)
                .is_none()
        );
        // Said where it is, and only there.
        let output = atomos_output::Output::new(false);
        assert!(super::selection_said(&output, &settings, &another, root));
        assert!(!super::selection_said(
            &output,
            &settings,
            &super::Destination::This,
            root
        ));
        // A machine's root that has no interfaces to read, and an interface
        // whose address cannot be read.
        assert!(super::sockets_here(&directory.path().join("nothing")).is_empty());
        let unread = directory.path().join("unread");
        std::fs::create_dir_all(unread.join("sys/class/net/wwan0")).expect("made");
        assert!(super::sockets_here(&unread).is_empty());
    }
}
