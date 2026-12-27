// SPDX-License-Identifier: Apache-2.0

//! The one installation, behind every front end that installs onto disks
//! -- `atomos install` and atomos Setup's install program (roadmap M8.29,
//! M8.18; the setupinstall review, finding 1): every hold an installation
//! makes, in one order, before anything is written, and then the writing.
//!
//! 1. An image whose vault its TPM opens refused, as long as Setup does not
//!    seal it there (decision 0258, roadmap M8.30); the settings, read and
//!    held to who names the machine and to the
//!    socket rule, as the image declares both ([`crate::declared`]): a
//!    class's device's settings name no machine, a single machine's name
//!    it, and a socket with no network untagged carries the image's PPPoE
//!    sessions alone (Q-121).
//! 2. Each disk they name: as the front end names it, or found by its
//!    serial, waited for where udev has not recorded it yet
//!    ([`crate::attached`]); whose the disks are ([`Destination`]).
//! 3. The machine's hardware held to what the image needs (decision 0099):
//!    what its configuration asks and the boot image's share of the UKI
//!    installed ([`atomos_hardware::requirements::with_the_boot_image`]) --
//!    refused below the minimum, and below the recommended level where the
//!    configuration acknowledges nothing (decision 0154); where the disks
//!    are another machine's, said to be held by nothing here.
//! 4. The version proven, for a machine that takes updates (decision
//!    0078): the manifest beside its UKI signed by an administrator the
//!    image lists, for this project, machine and version, naming this
//!    UKI's bytes -- copied onto every disk; for one that takes none,
//!    nothing.
//! 5. Every disk laid out and held to what it must hold, then confirmed by
//!    the front end -- `atomos install` asks the operator, Setup nobody --
//!    then written, read back, and the boot entries written last
//!    ([`crate::install`]).
//!
//! The first two are [`admitted`], every disk admitted to be written before
//! anything is ([`crate::admission`]); the rest [`installed`], which writes
//! what was admitted, through what it was admitted as. A front end with
//! minutes of work between them -- `atomos install`'s build -- admits
//! first, so that a disk that will not be written is said before that
//! work, and nothing can take a disk between its admission and its
//! writing.
//!
//! What the front ends differ in is what they install from -- the build
//! `atomos install` verified, or what atomos Setup started -- and what each
//! hook of theirs does ([`FrontEnd`]).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use atomos_hardware::capability::Capability;
use atomos_hardware::judged::Dimension;
use atomos_hardware::requirements::Requirements;
use atomos_output::{Output, Summary};

use crate::admission::Disk;
use crate::attached::{self, Records};
use crate::declared::Declared;
use crate::device::Device;
use crate::error::{Error, Said as _};
use crate::firmware::Firmware;
use crate::install::{self, Destination, Staging, Target, Unwritten, Written};

/// Where atomos Setup's install program marks that it installed the
/// machine and wrote its boot entry first in the firmware's order: the
/// condition of systemd's (`ConditionPathExists=`) on which the `setup`
/// module's unit starts the machine again once the program succeeded -- in
/// the program's own directory of `/run`, kept past its run, which nothing
/// else writes.
pub const INSTALLED: &str = "/run/atomos-setup/installed";

/// What is installed: what its image declares, its UKI -- with where it was
/// read, which a proof is said against -- and the system for every disk's
/// slot A, the manifest that proves its version among it where there is
/// one.
#[derive(Debug, Clone, Copy)]
pub struct Image<'a> {
    /// What the image declares.
    pub declared: &'a Declared,
    /// What it needs of a machine's hardware.
    pub needs: &'a Needs,
    /// The UKI, and where it was read.
    pub uki: (&'a Path, &'a [u8]),
    /// The system, as slot A carries it.
    pub system: atomos_image::disk::System<'a>,
}

/// What an image needs of a machine's hardware (decision 0099), as the
/// build recorded it: its requirements, the boot image's share among them,
/// and each dimension below the recommended level its configuration
/// acknowledges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Needs {
    /// The two levels.
    pub requirements: Requirements,
    /// The dimensions acknowledged below the recommended level.
    pub acknowledged: BTreeSet<Dimension>,
}

impl Needs {
    /// What the image that declares `declared` needs, its UKI `uki`: what
    /// its configuration asks with the boot image's share added, raised to
    /// the floor it declares
    /// ([`atomos_hardware::requirements::with_the_boot_image`]), the one
    /// rule the build records it by.
    #[must_use]
    pub fn declared(declared: &Declared, uki: &[u8]) -> Self {
        Self {
            requirements: atomos_hardware::requirements::with_the_boot_image(
                &declared.hardware,
                &declared.floor,
                uki.len() as u64,
            ),
            acknowledged: declared.acknowledged.clone(),
        }
    }
}

/// Who proves the version of an image that takes updates: the project, the
/// administrators the image lists, and where the manifest beside the UKI
/// was read.
#[derive(Debug, Clone, Copy)]
pub struct Proving<'a> {
    /// The project the machine is of.
    pub project: &'a str,
    /// The administrators the image lists, whose signature it takes, as
    /// the machine holds a manifest to them at its start.
    pub verifier: atomos_update::verifier::Ed25519<'a>,
    /// Where the manifest was read, or would be.
    pub at: &'a Path,
}

/// The settings of the machine installed: where they were read, and their
/// text, which every disk's ESP carries.
#[derive(Debug, Clone, Copy)]
pub struct Settings<'a> {
    /// Where they were read.
    pub at: &'a Path,
    /// What they say.
    pub text: &'a str,
}

/// The machine the installation runs on, as it is read: its root -- its
/// hardware, its disks and udev's records of them -- what its processor
/// can do, where its firmware's variables would be and its mount table.
#[derive(Debug, Clone)]
pub struct Here<'a> {
    /// The root it is read under.
    pub root: &'a Path,
    /// What its processor can do, as CPUID says.
    pub processor: BTreeSet<Capability>,
    /// Where its firmware's variables would be.
    pub efivars: &'a Path,
    /// Its mount table.
    pub mounts: &'a Path,
}

/// What the front end says of the disks: each it names itself, by its
/// serial; the sectors a file stands for; and whether the disks are for
/// another machine, whatever they are.
#[derive(Debug, Clone, Copy)]
pub struct Disks<'a> {
    /// The disks named, by their serials.
    pub named: &'a BTreeMap<String, PathBuf>,
    /// The sectors a file stands for: 512 where none is said.
    pub files: Option<atomos_image::sector::Size>,
    /// Whether the front end says they are another machine's.
    pub another: bool,
}

/// What a front end does at each of its moments of an installation.
pub trait FrontEnd {
    /// What sees udev record a disk it has handled under `root`, for a
    /// disk not attached yet.
    ///
    /// # Errors
    ///
    /// Where nothing can be watched.
    fn watching(&mut self, root: &Path) -> Result<Box<dyn Records>, Error> {
        Ok(Box::new(attached::Udev::watching(root)?))
    }

    /// Before the first wait for the disks of `missing`, not attached yet.
    ///
    /// # Errors
    ///
    /// What stops the installation before it waits.
    fn waiting(&mut self, _missing: &[&str]) -> Result<(), Error> {
        Ok(())
    }

    /// Once every disk is found, and whose they are: `settings` installed
    /// onto disks of `whose`.
    ///
    /// # Errors
    ///
    /// What stops the installation once they are found.
    fn found(
        &mut self,
        _settings: &atomos_settings::Settings,
        _whose: &Destination,
    ) -> Result<(), Error> {
        Ok(())
    }

    /// Once every disk is held and laid out, before any is written: the
    /// machine `machine` installed onto `targets`.
    ///
    /// # Errors
    ///
    /// What stops it, nothing written.
    fn confirmed(&mut self, _machine: &str, _targets: &[Target]) -> Result<(), Error> {
        Ok(())
    }

    /// Where each disk is laid out before it is written.
    ///
    /// # Errors
    ///
    /// No such place.
    fn staging(&mut self) -> Result<(PathBuf, &'static str), Error>;
}

/// The disks of an installation, admitted ([`admitted`]): the settings read
/// and held to the image, with their text, which every disk's ESP carries;
/// the machine they name; each disk, and what it was admitted as, opened as
/// it is written ([`install::targets`]); and whose they are.
#[derive(Debug)]
pub struct Admitted {
    /// The settings, as they were read.
    pub settings: atomos_settings::Settings,
    /// Their text.
    pub text: String,
    /// The machine's name, as its settings or its image name it.
    pub machine: String,
    /// Each disk.
    pub targets: Vec<Target>,
    /// What each disk was admitted as, in the order of `targets`.
    pub disks: Vec<Disk<Device>>,
    /// Whose they are.
    pub whose: Destination,
}

/// An installation done: the machine, its ID, each disk, whose they are,
/// and the boot entries written, or why none was.
#[derive(Debug)]
pub struct Installed {
    /// The machine's name, as its settings or its image name it.
    pub machine: String,
    /// The machine's ID, a line.
    pub id: String,
    /// Each disk.
    pub targets: Vec<Target>,
    /// Whose they are.
    pub whose: Destination,
    /// The boot entries written, or why none was.
    pub entries: std::result::Result<Vec<Written>, Unwritten>,
}

impl Installed {
    /// What is said of it ([`install::installed`]).
    #[must_use]
    pub fn summary(&self) -> Summary {
        install::installed(&self.machine, &self.id, &self.targets, &self.entries)
    }
}

/// Refused where the vault of the machine `name` is opened by its TPM
/// (`sealed`): atomos Setup seals it there as it installs the machine
/// (decision 0258), and does not seal yet (roadmap M8.30) -- installed now,
/// the machine would find no seal at its first start and stop at every
/// start. The first hold of an installation ([`admitted`]), which every
/// front end asks before anything else as well: Setup before it reads the
/// system it started, `atomos install` and an installer medium before they
/// build.
///
/// # Errors
///
/// A vault the TPM opens, said with why and what ends it.
pub fn not_sealed_yet(name: &str, sealed: bool) -> Result<(), Error> {
    if sealed {
        return Err(Error::new(format!(
            "{name}'s vault is opened by its TPM, which atomos Setup seals there as it installs \
             the machine (decision 0258) and does not seal yet (roadmap M8.30): installed now, \
             {name} would find no seal at its first start and stop at every start, so nothing \
             has been written (`unbuilt-tpm-staging`)"
        )));
    }
    Ok(())
}

/// The disks `settings` name for an image that declares `declared`, on the
/// machine `here`, admitted as `disks` and `front` say: the settings read
/// and held to the image, each disk found -- waited for where udev has not
/// recorded it yet -- and admitted to be written over whole, every one
/// before any is written, and whose they are, told to the front end.
///
/// # Errors
///
/// An image whose vault its TPM opens, which nothing seals yet; settings
/// that do not read or do not fit the image, a disk not found or one the
/// admission refuses, or what the front end refuses: nothing written.
pub fn admitted(
    declared: &Declared,
    settings: Settings<'_>,
    (here, disks): (&Here<'_>, Disks<'_>),
    front: &mut dyn FrontEnd,
    output: &Output,
) -> Result<Admitted, Error> {
    not_sealed_yet(&declared.machine, declared.sealed)?;
    let read = settings_read(settings, declared)?;
    let machine = read
        .hostname
        .clone()
        .unwrap_or_else(|| declared.machine.clone());
    let located = located(&read, (here, disks.named), front, output)?;
    let (targets, admitted) = install::targets(&read, &located, disks.files)?;
    let machines = under(here.root);
    let devices = here.root.join(install::DEVICES.trim_start_matches('/'));
    let whose = install::destination(
        disks.another,
        targets.iter().map(|target| {
            (
                target.device,
                install::external(&machines, (target.device, target.numbers), &devices),
            )
        }),
    );
    front.found(&read, &whose)?;
    Ok(Admitted {
        settings: read,
        text: settings.text.to_owned(),
        machine,
        targets,
        disks: admitted,
        whose,
    })
}

/// `image` installed onto the disks `admitted` holds, on the machine
/// `here`, as `front` says: every hold first, and then the writing, as the
/// module says. Said on `output`.
///
/// # Errors
///
/// What refuses the installation, said before anything is written where it
/// can be: a machine that does not carry the image, a version not proven,
/// a disk too small, what the front end refuses -- or what went wrong
/// writing.
pub fn installed(
    image: &Image<'_>,
    (admitted, proving): (Admitted, Option<Proving<'_>>),
    here: &Here<'_>,
    front: &mut dyn FrontEnd,
    output: &Output,
) -> Result<Installed, Error> {
    let declared = image.declared;
    let Admitted {
        text,
        machine,
        targets,
        disks,
        whose,
        ..
    } = admitted;
    hardware_held(image, &whose, here, output)?;
    if declared.updates && proving.is_none() {
        return Err(Error::new(format!(
            "{} takes updates, and nobody was named to prove its version -- the administrators \
             its image lists: nothing has been written",
            declared.machine
        )));
    }
    let system = atomos_image::disk::System {
        proof: proven(
            &declared.machine,
            image.uki,
            (image.system.version, image.system.proof),
            proving,
        )?,
        ..image.system
    };
    let machines = under(here.root);
    let devices = here.root.join(install::DEVICES.trim_start_matches('/'));
    let id = install::machine_id()?;
    let listed = install::listed(declared, (&targets, &machines, &devices), &machine)?;
    let beside = install::beside(&id, text.as_bytes(), &listed);
    let layouts = install::laid_out(
        declared,
        (image.uki.1, &beside),
        Some(system),
        &targets,
        &machine,
    )?;
    front.confirmed(&machine, &targets)?;
    let (staged, what) = front.staging()?;
    let written = install::written(
        (&targets, disks),
        &layouts,
        Staging { at: &staged, what },
        output,
    )?;
    install::read_back(&targets, written, image.uki.1, &machine, output)?;
    // Last, once every disk holds what it starts (decision 0102).
    let entries = install::entries_first(
        &Firmware::read(here.efivars, here.mounts),
        &whose,
        (&layouts, &targets),
        &devices,
    );
    Ok(Installed {
        machine,
        id,
        targets,
        whose,
        entries,
    })
}

/// The machine whose root is `root`, as the pools find its disks: every
/// path of [`atomos_pools::Machine::this`] under it.
fn under(root: &Path) -> atomos_pools::Machine {
    let this = atomos_pools::Machine::this();
    let at = |path: &Path| root.join(path.strip_prefix("/").unwrap_or(path));
    atomos_pools::Machine {
        block: at(&this.block),
        dev: at(&this.dev),
        hostid: at(&this.hostid),
        record: at(&this.record),
        members: at(&this.members),
        arc_share: at(&this.arc_share),
        arc_parameter: at(&this.arc_parameter),
    }
}

/// The settings `settings` read, held to who names the machine, to the
/// socket rule and to the pools the image declares, as `declared` says
/// each ([`crate::install::pools_given`]): the first hold of [`admitted`],
/// and the one `atomos installer write` holds each machine's settings to
/// before a medium carries them for Setup -- whatever Setup holds them to
/// that needs no disk.
///
/// # Errors
///
/// Settings that do not read or do not fit the image, naming where, or
/// whose disks do not make the pools it declares.
pub fn settings_read(
    settings: Settings<'_>,
    declared: &Declared,
) -> Result<atomos_settings::Settings, Error> {
    let read =
        atomos_settings::Settings::read_for(settings.text, declared.naming).map_err(|refused| {
            let at = match refused.position {
                Some((line, column)) => format!("{}:{line}:{column}", settings.at.display()),
                None => settings.at.display().to_string(),
            };
            Error::because(at, refused.error)
        })?;
    read.check_sessions(&declared.sessions).said_with(|| {
        format!(
            "{}, for the image of {}",
            settings.at.display(),
            declared.machine
        )
    })?;
    let given: Vec<&str> = read
        .pools
        .iter()
        .flat_map(|pool| pool.disks.iter().map(|_| pool.pool.as_str()))
        .collect();
    crate::install::pools_given(declared, &given)?;
    Ok(read)
}

/// Each disk `settings` name, by its serial: where `named` puts it, or
/// where it is attached under `here`'s root, waited for until udev
/// records it ([`attached::found`]) -- the front end told before the first
/// wait: what [`admitted`] finds first.
///
/// # Errors
///
/// What [`attached::found`] refuses, or the front end.
pub fn located(
    settings: &atomos_settings::Settings,
    (here, named): (&Here<'_>, &BTreeMap<String, PathBuf>),
    front: &mut dyn FrontEnd,
    output: &Output,
) -> Result<BTreeMap<String, PathBuf>, Error> {
    let serials: Vec<&str> = settings
        .pools
        .iter()
        .flat_map(|pool| &pool.disks)
        .map(String::as_str)
        .filter(|serial| !named.contains_key(*serial))
        .collect();
    let mut located = named.clone();
    if !serials.is_empty() {
        // Each hook of the front end's in its turn: none is asked while
        // the other is lent.
        let front = std::cell::RefCell::new(front);
        located.extend(attached::found(
            here.root,
            &serials,
            (attached::RECORDED_WITHIN, &mut || {
                front.borrow_mut().watching(here.root)
            }),
            &mut |missing| front.borrow_mut().waiting(missing),
            output,
        )?);
    }
    Ok(located)
}

/// The machine `here` held to what `image` needs of its hardware
/// ([`Needs`]), where the disks are its own (`whose`). Each shortfall the
/// configuration acknowledges is said; where the disks are another machine's, that nothing here holds
/// its hardware, and what does.
///
/// # Errors
///
/// Hardware that does not read, or a machine that does not carry the
/// image: nothing written.
pub fn hardware_held(
    image: &Image<'_>,
    whose: &Destination,
    here: &Here<'_>,
    output: &Output,
) -> Result<(), Error> {
    if let Destination::Another(why) = whose {
        output.note(&format!(
            "The machine's hardware is not checked here: {why}. Its updates refuse what it \
             cannot carry, and `atomos doctor` on it says whether it carries the image"
        ));
        return Ok(());
    }
    let inventory = atomos_hardware::inventory::Inventory::of(here.root, here.processor.clone())
        .said(
            "reading this machine's hardware, which the image is held to before anything is \
             written: nothing has been written",
        )?;
    let judgement = atomos_hardware::judged::judged(&image.needs.requirements, &inventory);
    let acknowledged = atomos_hardware::judged::held(&judgement, &image.needs.acknowledged)
        .said("this machine does not carry the image, and nothing has been written")?;
    // Said by its finding's identifier, as a note: the catalogue's entries
    // are the configuration's (`atomos_catalogue`), which nothing on the
    // machine's side reaches.
    for shortfall in acknowledged {
        output.note(&format!(
            "{shortfall}, which the configuration acknowledges ({})",
            shortfall.dimension.finding()
        ));
    }
    Ok(())
}

/// The manifest `proof` beside the UKI `uki` -- its path and its bytes --
/// that proves the version `version` of the machine `machine`, held to
/// `proving`, for a machine that takes updates (decision 0078): what
/// every disk carries beside the UKI; nothing for one that takes none,
/// whom nobody proves. Held first to what the machine will ask of it --
/// signed by an administrator the project admits, for this machine and
/// version, naming this UKI's bytes -- so that no disk is written whose
/// start would refuse it.
///
/// # Errors
///
/// No manifest beside the UKI, or one that does not prove it: nothing
/// written.
pub fn proven<'a>(
    machine: &str,
    uki: (&Path, &[u8]),
    (version, proof): (&str, Option<&'a [u8]>),
    proving: Option<Proving<'_>>,
) -> Result<Option<&'a [u8]>, Error> {
    let Some(proving) = proving else {
        return Ok(None);
    };
    let bytes = proof.ok_or_else(|| {
        Error::new(format!(
            "no {} lies beside {}: the manifest that proves its version -- a machine that takes \
             updates is installed with it beside its UKI (decision 0078), and a build of this \
             atomos writes it there: build the machine again, and nothing has been written",
            proving.at.display(),
            uki.0.display()
        ))
    })?;
    atomos_update::proof::proves(
        bytes,
        (version, proving.at),
        uki,
        &proving.verifier,
        (proving.project, machine),
    )
    .said_with(|| {
        format!(
            "{} does not prove the version of {}, and nothing has been written",
            proving.at.display(),
            uki.0.display()
        )
    })?;
    Ok(Some(bytes))
}

#[cfg(test)]
mod tests;
