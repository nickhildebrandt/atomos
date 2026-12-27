// SPDX-License-Identifier: Apache-2.0

//! `atomos install`: a machine whose wiring is known in advance, installed
//! from the command line (Q-139, V4, docs/planning/the-installer.md's 5a).
//!
//! What atomos Setup's install program does on the machine itself, from the
//! build PC or on the machine: the image built bound to the one machine its
//! settings describe, held to what its hardware needs and confirmed by the
//! machine's name typed out -- and then the installer's own steps
//! ([`atomos_installer::install`]), which Setup takes the same way: its
//! disks found by their serials, each held to what it must hold and said by
//! name, each laid out by the one layout every disk of atomos's is -- the
//! partition table, an ESP with the UKI, the machine's ID and the copy of
//! its settings, the system in slot A, and the pool's partition, empty and
//! marked as its member by its number among the pool's disks, which the
//! machine creates the pool on at its first start (Q-370) -- and read back.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error};
use atomos_installer::install::{Destination, ID_ON_THE_ESP, SETTINGS_ON_THE_ESP, Target};
use atomos_installer::installation::{Disks, FrontEnd, Here, Image, Settings};
use atomos_output::Output;

use crate::program::{Wanted, Where};
use crate::{build, reading, vault};

mod beside;
pub(crate) mod finished;
mod firmware;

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
        cache,
        keys,
        beside,
        for_another_machine,
        image: given,
        sector_size,
        unlocking,
    } = asked
    else {
        anyhow::bail!("atomos install was not asked for");
    };
    // One asker for the command: the passphrase of the administrator's key,
    // asked once.
    let asking = vault::Asking::new(yes, unlocking);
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
    // Whether what the machine's build opens can be opened, said before
    // any disk is prepared (REQ-VAULT-241); an image built already is
    // installed as it is, and opens nothing.
    if given.is_none() {
        asking.before_opening(&crate::derived::opening(&places, keys.as_deref())?)?;
    }
    // The build's files beside what the disks are written from, not in the
    // working directory: what is installed is the disks.
    let into = written_beside(cache.as_ref())?.join(name);
    let asked = Where {
        output: Some(&into),
        programs: crate::shipped::Directory::of(programs),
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
                None => image(place, &asked, &asking, output)?,
            };
            let spools = written_beside(cache.as_ref())?;
            self::beside::finished(prepared, &built, (yes, &spools), output)?
        }
        None => install(
            (place, project, name),
            &asked,
            (disks, &asking, *for_another_machine, *sector_size),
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

/// Refused where the vault of `config`, the machine `name`, opens at boot --
/// by its TPM, or by a passphrase typed or handed over by the hypervisor --
/// as the installer refuses it
/// ([`atomos_installer::installation::not_keyed_yet`]): it opens with the
/// device's own key (D-20261224-0120), which atomos Setup alone makes as it
/// installs the machine. Said before anything is built or written, by every
/// command that writes a machine's disk; the warning `unbuilt-tpm-staging`
/// says it at every build of such a machine, asking the same check
/// ([`atomos_config::schema::Config::vault_opened_at_boot`]) -- held where
/// the TPM opens the vault, said alone where a passphrase or the hypervisor
/// does -- and both go when atomos Setup makes the device's key
/// (06-setupseals, roadmap M8.30).
///
/// # Errors
///
/// A vault that opens at boot, said with why and what ends it.
pub(crate) fn keyed_by_setup_alone(
    name: &str,
    config: &atomos_config::schema::Config,
) -> Result<(), Error> {
    Ok(atomos_installer::installation::not_keyed_yet(
        name,
        config.vault_opened_at_boot().is_some(),
    )?)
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
    asking: &vault::Asking,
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
                (output, asking),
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
/// not held to the image here: by the installer's one installation
/// ([`atomos_installer::installation`]), as atomos Setup installs, every
/// disk admitted before the build and the operator asked before anything
/// is written.
///
/// # Errors
///
/// What stops it, said before anything is written where it can be: a disk
/// not found or refused, a build that fails, settings that do not fit the
/// image, a disk too small or not confirmed, a machine that does not carry
/// the image -- or what went wrong writing one.
pub(crate) fn install(
    (place, project, name): (&reading::Place, &Path, &str),
    asked: &Where<'_>,
    (named, asking, another, files): (
        &[String],
        &vault::Asking,
        bool,
        Option<atomos_image::sector::Size>,
    ),
    given: Option<&Path>,
    output: &Output,
) -> Result<Installed, Error> {
    let yes = asking.yes();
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
    keyed_by_setup_alone(name, &config)?;
    let settings_at = asked
        .settings
        .context("an installation is of one machine: --settings names its file")?;
    // Read again by the build, held there to who names the machine, and by
    // the installation, held there to the image.
    let (settings, machine) = crate::machine::installed(settings_at, name)?;
    let named = named_disks(named)?;
    // Before the build, which takes minutes, and before any disk is looked
    // for or waited for: a run that would stop to ask, with nobody there to
    // answer, is refused now (§6b).
    if !yes && !atomos_tui::attended() && onto_a_device(&settings, &named) {
        return Err(atomos_tui::Error::Unattended(format!(
            "installing {machine} onto {} disk(s)",
            settings
                .pools
                .iter()
                .map(|pool| pool.disks.len())
                .sum::<usize>()
        ))
        .into());
    }
    // What the image declares, derived as the build derives what it writes
    // into the image for atomos Setup.
    let declared = atomos_modules::setup::declared(&config);
    let text = crate::reading::hand_written(settings_at)?;
    let mut front = Command {
        yes,
        cache: asked.cache,
        output,
    };
    // Every disk admitted before the build, and before the operator is
    // asked: a refusal of any one comes while nothing has been written, and
    // what was admitted is what is written.
    let admitted = atomos_installer::installation::admitted(
        &declared,
        Settings {
            at: settings_at,
            text: &text,
        },
        (
            &this_machine(),
            Disks {
                named: &named,
                files,
                another,
                reader: atomos_installer::serial::Reader::under_yes(yes),
            },
        ),
        &mut front,
        output,
    )?;
    let built = match given {
        Some(uki) => uki.to_path_buf(),
        None => image(place, asked, asking, output)?,
    };
    // And the system for every disk's slot A, which the build wrote beside
    // the UKI and its command line names (decision 0061); what it needs of a
    // machine, as the build recorded it.
    let (uki, slot) = crate::slot::read(&built)?;
    let needs = crate::doctor::needs(&built)?;
    let installed = atomos_installer::installation::installed(
        &Image {
            declared: &declared,
            needs: &needs,
            uki: (&built, &uki),
            system: slot.in_its_slot(),
        },
        admitted,
        &this_machine(),
        &mut front,
        output,
    )?;
    output.summary(&installed.summary());
    Ok(Installed {
        files: installed
            .targets
            .into_iter()
            .filter(|target| !target.device)
            .map(|target| target.path)
            .collect(),
        built,
    })
}

/// Whether the settings put a pool on a disk that is a device: one found by
/// its serial, or one `named` names that is a block device.
fn onto_a_device(settings: &atomos_settings::Settings, named: &BTreeMap<String, PathBuf>) -> bool {
    use std::os::unix::fs::FileTypeExt as _;
    settings
        .pools
        .iter()
        .flat_map(|pool| &pool.disks)
        .any(|serial| {
            named.get(serial).is_none_or(|path| {
                std::fs::metadata(path).is_ok_and(|found| found.file_type().is_block_device())
            })
        })
}

/// `atomos install` as the installation's front end: the operator asked
/// before anything is written, each disk laid out in the cache.
struct Command<'a> {
    /// Whether the operator answered already.
    yes: bool,
    /// The cache the command names, where none is the user's.
    cache: Option<&'a PathBuf>,
    /// Where it says what it does.
    output: &'a Output,
}

impl FrontEnd for Command<'_> {
    fn found(
        &mut self,
        settings: &atomos_settings::Settings,
        whose: &Destination,
    ) -> Result<(), atomos_installer::Error> {
        // The hardware the settings select, said where it is not this
        // machine's: installed from the build PC onto a disk it carries to
        // the machine, nothing of the selection was found here (decision
        // 0133).
        selection_said(self.output, settings, whose, Path::new("/"));
        Ok(())
    }

    fn confirmed(
        &mut self,
        machine: &str,
        targets: &[Target],
    ) -> Result<(), atomos_installer::Error> {
        if targets.iter().any(|target| target.device) && !self.yes {
            confirmed(machine, targets, self.output, &atomos_tui::confirm)
                .map_err(|error| atomos_installer::Error::FrontEnd(error.into()))?;
        }
        Ok(())
    }

    fn staging(&mut self) -> Result<(PathBuf, &'static str), atomos_installer::Error> {
        written_beside(self.cache)
            .map(|at| (at, "the cache's"))
            .map_err(|error| atomos_installer::Error::FrontEnd(error.into()))
    }
}

/// This machine, as an installation reads it: under its root, its
/// processor's by CPUID, its firmware's variables and its mount table where
/// the kernel has them.
fn this_machine() -> Here<'static> {
    Here {
        root: Path::new("/"),
        processor: atomos_hardware::cpuid::Processor::detected(),
        efivars: Path::new(atomos_init::esp::EFIVARS),
        mounts: Path::new(atomos_mounts::MOUNTINFO),
    }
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

/// The machine's name typed out, after every disk to be written over is said
/// by name (Q-139) ([`overwritten`]), as `ask` asks it
/// ([`atomos_tui::confirm`], at the terminal).
fn confirmed(
    hostname: &str,
    targets: &[Target],
    output: &Output,
    ask: &dyn Fn(&str, &str) -> Result<bool, atomos_tui::Error>,
) -> Result<(), Error> {
    typed_by(&overwritten(hostname, targets), hostname, output, ask)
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
        let atomos_installer::serial::Identification::Unidentified { shown } =
            &target.identification
        else {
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

/// `question` asked at the terminal, and confirmed by typing the machine's
/// name, `hostname`.
fn typed(question: &str, hostname: &str, output: &Output) -> Result<(), Error> {
    typed_by(question, hostname, output, &atomos_tui::confirm)
}

/// [`typed`], asked as `ask` asks it.
fn typed_by(
    question: &str,
    hostname: &str,
    output: &Output,
    ask: &dyn Fn(&str, &str) -> Result<bool, atomos_tui::Error>,
) -> Result<(), Error> {
    let confirmed = output.suspended(|| ask(question, hostname))?;
    if !confirmed {
        anyhow::bail!("not confirmed, and nothing has been written");
    }
    Ok(())
}

#[cfg(test)]
pub(super) mod tests;
