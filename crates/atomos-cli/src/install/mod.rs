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

use atomos_error::{Context as _, Error};
use atomos_gettext::Message;
use atomos_installer::install::{Destination, SETTINGS_ON_THE_ESP, Target};
use atomos_installer::installation::{Disks, FrontEnd, Here, Image, Settings};
use atomos_output::Output;

use crate::assignment::Assigned;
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
/// As [`install`], or a configuration that names more than one machine.
#[expect(
    clippy::disallowed_methods,
    reason = "atomos install builds the image it lays onto a disk: its reading takes the build's grant (R139-7)"
)]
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
        return Err(Error::message("atomos install was not asked for"));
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
    // Whoever builds an image runs the commands its variables name: the
    // grant is taken before the project is read (R139-7). An image given
    // is built already: its project is read with the values its record
    // names, and runs none.
    let places = match given.as_deref() {
        Some(uki) => {
            finished::places_of_the_image(config.as_deref(), uki, no_machine_of_a_project)?
        }
        None => reading::places_with(
            config.as_deref(),
            crate::build::granted(crate::build::Building::Install),
        )?,
    };
    let [place] = places.as_slice() else {
        return Err(Error::message(format!(
            "an installation is of one machine, and this names {}: name the machine",
            places.len()
        )));
    };
    // A machine of a project, and its settings held to it as every command
    // that builds holds them: the machine they name is the one installed.
    let (_, name) = of_a_project(place)?;
    let assigned = crate::assignment::alone(place, Some(settings))?;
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
        ..Where::default()
    };
    let given = given
        .as_deref()
        .map(|uki| finished::verified(place, uki, output))
        .transpose()?;
    let installed = match beside {
        Some(disk) => {
            let machine = self::beside::Machine::this(*for_another_machine);
            let prepared =
                self::beside::prepared(assigned, (disk, *sector_size), (yes, &machine, output))?;
            let built = match given {
                Some(uki) => uki,
                None => image(
                    assigned,
                    &asked,
                    (&asking, build::Building::Install),
                    output,
                )?,
            };
            let spools = written_beside(cache.as_ref())?;
            self::beside::finished(prepared, &built, (yes, &spools), output)?
        }
        None => install(
            assigned,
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

/// The project and the name of the machine `place` is: an installation is
/// of a project's machine, never of a file of its own.
///
/// # Errors
///
/// A place that is no machine of a project, said naming its file.
pub(super) fn of_a_project(place: &reading::Place) -> Result<(&reading::Resolution, &str), Error> {
    match place {
        reading::Place::Machine { project, name, .. } => Ok((project, name)),
        reading::Place::File(file) => Err(no_machine_of_a_project(file)),
    }
}

/// The refusal of `file`, which is no machine of a project: an
/// installation is of one, with or without an image built already.
fn no_machine_of_a_project(file: &Path) -> Error {
    Error::message(format!(
        "{} is no machine of a project: an installation is of a project's machine",
        file.display()
    ))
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
/// publish`), `by` the one or the other: the file of the first format the
/// configuration names.
///
/// # Errors
///
/// A build that fails, or one that placed no file.
#[expect(
    clippy::disallowed_methods,
    reason = "the image built for an installation or a publication, with the build's grant of the command that builds it (R139-7)"
)]
pub(crate) fn image(
    machine: Assigned<'_>,
    asked: &Where<'_>,
    (asking, by): (&vault::Asking, build::Building),
    output: &Output,
) -> Result<PathBuf, Error> {
    let commands = build::granted(by);
    // The command's one build: its hold on the cache, and the collection
    // once it is done, whether it went through or not.
    let made = crate::cache::Commanding::holding(
        asked.cache,
        (std::slice::from_ref(machine.place()), asked.cache_size),
        Some(output),
        |command| {
            build::build(
                machine,
                (asked, command),
                crate::program::Inputs::now(commands),
                Wanted::WhatShips,
                (output, asking, &atomos_modulekit::proofs::Kept::new()),
                (build::Afterwards::Told, None),
            )
        },
    )?;
    Ok(made.uki)
}

/// Install the machine `place` describes, bound by the settings at
/// `settings`, onto its disks -- found by their serials, or as `named` names
/// them (`<serial>=<path>`) -- from the finished build at `given`, verified
/// already, or one built here; for `another` machine where the command
/// says so, whose hardware is not held to the image here: by the
/// installer's one installation ([`atomos_installer::installation`]), as
/// atomos Setup installs, every disk admitted before the build and the
/// operator asked before anything is written.
///
/// # Errors
///
/// What stops it, said before anything is written where it can be: a disk
/// not found or refused, a build that fails, settings that do not fit the
/// image, a disk too small or not confirmed, a machine that does not carry
/// the image -- or what went wrong writing one.
pub(crate) fn install(
    assigned: Assigned<'_>,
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
    let place = assigned.place();
    let (project, name) = of_a_project(place)?;
    let config = project.alone(name, output)?.machine.config;
    // A virtual machine's disk is written into a file by the installer,
    // never installed onto disks (decision 0141): one way for each.
    if config.target.value == atomos_config::schema::Target::Vm {
        return Err(Error::message(format!(
            "{name} is a virtual machine, which is installed onto no disk: its disk is written \
             into a file as the one raw image every hypervisor imports -- `atomos installer \
             write {name}.img {}` -- and nothing has been built or written",
            place.file().display()
        )));
    }
    keyed_by_setup_alone(name, &config)?;
    let settings_at = assigned
        .settings()
        .context("an installation is of one machine: --settings names its file")?;
    // Read again by the build, held there to who names the machine, and by
    // the installation, held there to the image.
    let (settings, machine) = crate::machine::installed(settings_at, name)?;
    let named = named_disks(named)?;
    // Before the build, which takes minutes, and before any disk is looked
    // for or waited for: a run that would stop to ask, with nobody there to
    // answer, is refused now (§6b).
    if !yes && !atomos_tui::attended() && onto_a_device(&settings, &named) {
        let onto = DISKS.english_counted(
            settings
                .pools
                .iter()
                .map(|pool| pool.disks.len())
                .sum::<usize>() as u64,
        );
        return Err(
            atomos_tui::Error::Unattended(format!("installing {machine} onto {onto}")).into(),
        );
    }
    // What the image declares, derived as the build derives what it writes
    // into the image for atomos Setup.
    let declared = atomos_modules::setup::declared(&config);
    let text = crate::reading::hand_written(settings_at)?;
    let mut front = Command {
        yes,
        cache: asked.cache,
        output,
        ask: &atomos_tui::confirm,
        version: String::new(),
    };
    let signers = signers_in(&crate::install::finished::db_certificate(place));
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
                signers: signers.as_ref(),
            },
        ),
        &mut front,
        output,
    )?;
    let built = match given {
        Some(uki) => uki.to_path_buf(),
        None => image(assigned, asked, (asking, build::Building::Install), output)?,
    };
    // And the system for every disk's slot A, which the build wrote beside
    // the UKI and its command line names (decision 0061); what it needs of a
    // machine, as the build recorded it.
    let (uki, slot) = crate::slot::read(&built)?;
    let needs = crate::doctor::needs(&built)?;
    slot.in_its_slot().version.clone_into(&mut front.version);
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
    /// How the operator confirms an erasure: the question, and the word
    /// that confirms it ([`atomos_tui::confirm`], at the terminal).
    ask: &'a dyn Fn(&str, &str) -> Result<bool, atomos_tui::Error>,
    /// The version installed, once it is built.
    version: String,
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

    /// The one erasure's questions, as atomos Setup asks them
    /// ([`atomos_installer::erasure::confirmed`]): blank disks go on, and
    /// each disk that holds anything is written over only once its word is
    /// typed out at the terminal -- or `--yes` answered them in advance. A
    /// file standing for a disk is the operator's own output, written as
    /// it is.
    fn confirmed(
        &mut self,
        machine: &str,
        targets: &[Target],
    ) -> Result<(), atomos_installer::Error> {
        use atomos_installer::erasure::{Answer, Asking, Found, Question};
        let devices: Vec<Target> = targets
            .iter()
            .filter(|target| target.device)
            .cloned()
            .collect();
        for unidentified in unidentified(&devices) {
            self.output.note(&unidentified);
        }
        let ask = |question: &Question| {
            let asked = question.to_string();
            match self
                .output
                .suspended(|| (self.ask)(&asked, question.word.typed()))
            {
                Ok(true) => Ok(Answer::Typed),
                Ok(false) => Ok(Answer::Other),
                Err(atomos_tui::Error::Unattended(_)) => Ok(Answer::Nobody),
                Err(error) => Err(atomos_installer::Error::FrontEnd(Box::new(error))),
            }
        };
        let keeping = format!(
            "to keep {machine}'s data, start {machine} from its disks; `atomos publish` brings it \
             a new version where {machine} runs a receiver of versions"
        );
        atomos_installer::erasure::confirmed(
            &Found::of(machine, &devices),
            self.output,
            &Asking {
                program: "atomos install",
                version: &self.version,
                keeping: &keeping,
                ask: (!self.yes).then_some(&ask),
            },
        )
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
        command_line: Some(Path::new(atomos_hardware::vulnerability::COMMAND_LINE)),
        efivars: atomos_uefi_variables::Variables::at(atomos_uefi_variables::EFIVARS),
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
    let named = settings.sockets_named();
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
        reason = "a person's command: the install makes its own spool directory its own alone"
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
        std::fs::copy(record, &at).with_context(|| {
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
            return Err(Error::message(format!("--disk names {serial} twice")));
        }
    }
    Ok(out)
}

/// The project's certificates, read from its db certificate at `path`,
/// which tell its installations on the disks
/// (`atomos_installer::contents::Holds::of_this`): none where its keys are
/// not here or do not read, and then no disk holds this machine's
/// installation -- each is asked for as anything else a disk holds.
fn signers_in(path: &Path) -> Option<atomos_image::signed_data::Vouching> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| atomos_image::signed_data::Vouching::read_pem(&text).ok())
}

/// What is said of each disk of `targets` that no serial identifies,
/// before what it holds is: that it is the disk only as `--disk` names it,
/// with every serial shown of it (R19-7).
fn unidentified(targets: &[Target]) -> Vec<String> {
    targets
        .iter()
        .filter_map(|target| {
            let atomos_installer::serial::Identification::Unidentified { shown } =
                &target.identification
            else {
                return None;
            };
            let (path, serial) = (target.path.display(), &target.serial);
            Some(if shown.is_empty() {
                format!(
                    "No serial identifies {path}: it is the disk {serial} only as --disk names it."
                )
            } else {
                format!(
                    "No serial identifies {path} as the disk {serial}: it is that disk only as \
                     --disk names it, and {}.",
                    shown.join("; ")
                )
            })
        })
        .collect()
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
        return Err(Error::message(
            "not confirmed, and nothing has been written",
        ));
    }
    Ok(())
}

/// A count of disks.
const DISKS: Message = Message::counted("%s disk", "%s disks");

#[cfg(test)]
mod tests {
    use super::named_disks;

    /// Verifies: REQ-INSTALL-113, REQ-INSTALL-116. Technique: fault-injection. Oracle:
    /// specification.
    /// `atomos install` given no image builds the machine's own once every
    /// disk is admitted and before any is written -- onto the disk its pool
    /// is named on, and beside another system: a build that fails, its
    /// programs not there, leaves each disk as it was -- its partition
    /// table, its length, the blocks it has on its file system and when it
    /// was last written. Of a sparse disk, the blocks see a write into a
    /// hole only; when it was last written sees any write, into a part
    /// already written -- the other system's partition, the ESP, the
    /// tables -- too.
    #[test]
    fn a_build_that_fails_in_an_installation_leaves_every_disk_as_it_was() {
        use std::os::unix::fs::FileExt as _;
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        for (file, text) in FINISHED {
            std::fs::write(at.join(file), text).expect("written");
        }
        // Its pool's data answered, as the installed test's machine answers
        // it, so that what holds the build is its programs alone.
        let gw = at.join("gw.atomos.yaml");
        let mut text = std::fs::read_to_string(&gw).expect("read");
        text.push_str(
            "acknowledge:\n  - warning: data-without-backup\n    digest: \
             7701a109d2b17fe8f3d867184b9e62dd971e22ec0a9e5b20b9a9cf5f0a55309e\n    because: a \
             test's disk, thrown away with it\n",
        );
        std::fs::write(&gw, text).expect("written");
        atomos_config::recommended::write(at).expect("its choices written");
        let disk = at.join("disk.raw");
        std::fs::File::create(&disk)
            .and_then(|file| file.set_len(64 << 30))
            .expect("a disk");
        let beside = at.join("beside.raw");
        super::beside::tests::a_disk_beside_another_system(&beside, &[], "Basic data partition");
        let none = at.join("no-programs");
        std::fs::create_dir(&none).expect("made");
        let table = |disk: &std::path::Path| {
            let mut read = vec![0u8; 34 * 512];
            std::fs::File::open(disk)
                .and_then(|file| file.read_exact_at(&mut read, 0))
                .expect("read");
            read
        };
        let state = |disk: &std::path::Path| (table(disk), written_state(disk));
        let output = atomos_output::Output::new(false);
        for (name, disks, onto) in [
            ("gw", vec![format!("S1={}", disk.display())], None),
            ("laptop", Vec::new(), Some(beside.clone())),
        ] {
            let before = [state(&disk), state(&beside)];
            let asked = crate::command_line::arguments::Command::Install {
                config: Some(at.join(format!("{name}.atomos.yaml"))),
                settings: at.join(format!("{name}.settings.yaml")),
                disks,
                programs: crate::command_line::arguments::Programs {
                    directory: Some(none.clone()),
                },
                cache: Some(at.join("cache")),
                keys: None,
                beside: onto,
                for_another_machine: false,
                image: None,
                sector_size: None,
                unlocking: crate::command_line::arguments::Unlocking::default(),
            };
            let refused = super::command(&asked, true, &output).expect_err("the build fails");
            let said = atomos_error::said(refused.as_ref());
            assert!(
                said.contains(&format!(
                    "not in {}, where this atomos takes its programs from",
                    none.display()
                )),
                "{name}: {said}"
            );
            assert_eq!(
                [state(&disk), state(&beside)],
                before,
                "{name}: every disk as it was"
            );
        }
        // And the oracle sees a write past the table, where `--beside`
        // would make one. Into a part already written -- the other system's
        // partition, whose blocks the file has -- only by when it was last
        // written, dated long past first so that no clock's grain hides the
        // write; into the free stretch after it, where `--beside` lays its
        // own, by the blocks it gives the file as well.
        let (theirs, sectors) = super::beside::tests::THEIRS;
        let written_at = |sector: u64| {
            std::fs::OpenOptions::new()
                .write(true)
                .open(&beside)
                .and_then(|file| file.write_all_at(&[1], sector * 512))
                .expect("written");
        };
        std::fs::OpenOptions::new()
            .write(true)
            .open(&beside)
            .and_then(|file| file.set_modified(std::time::UNIX_EPOCH))
            .expect("dated");
        let before = state(&beside);
        written_at(theirs + 1);
        let after = state(&beside);
        assert_eq!(
            (&after.0, after.1.1),
            (&before.0, before.1.1),
            "the table and the blocks as they were"
        );
        assert_ne!(
            after.1, before.1,
            "a write into a part already written seen"
        );
        let before = after;
        written_at(theirs + sectors + 2048);
        let after = state(&beside);
        assert_eq!(after.0, before.0, "the table untouched");
        assert_ne!(
            after.1.1, before.1.1,
            "a write into the free stretch gives blocks"
        );
    }

    /// A disk of the pool `data` at `/dev/sdx`, by the serial `S1`, a
    /// device where `device` says so and a file where not, holding
    /// `holds`.
    fn target(
        device: bool,
        holds: atomos_installer::contents::Holds,
    ) -> atomos_installer::install::Target {
        atomos_installer::install::Target {
            pool: "data".to_owned(),
            member: 1,
            partition: atomos_image::gpt::Guid::from_bytes([1; 16]),
            serial: "S1".to_owned(),
            identification: atomos_installer::serial::Identification::BySerial,
            path: std::path::PathBuf::from("/dev/sdx"),
            bytes: 64 << 30,
            sector: atomos_image::sector::Size::Bytes512,
            device,
            numbers: (8, 0),
            said: "a test's, 64.0 GiB".to_owned(),
            holds,
        }
    }

    #[test]
    fn atomos_install_asks_the_one_erasure_s_questions_and_its_old_question_is_gone() {
        // Requirement: the coordinator's ruling of 2026-12-30 on the
        // independent review of realuse-r4-1, decision 5 -- `atomos install`
        // asks the same questions through the same code as atomos Setup, one
        // act with one confirmation: a blank disk is asked nothing; a disk
        // that holds anything is written over only once its word -- here
        // its serial, never the machine's name a habit types -- is typed;
        // `--yes` answers in advance; a file standing for a disk is the
        // operator's own output. Technique: decision table over what the
        // disk holds, device or file, `--yes`, and the line typed. Oracle:
        // the questions asked and what was refused.
        use atomos_installer::contents::Holds;
        use atomos_installer::installation::FrontEnd as _;
        let output = atomos_output::Output::new(false);
        for (device, holds, yes, typed, asked, confirms) in [
            (true, Holds::Nothing, false, "gw", false, true),
            (true, Holds::Partitions, false, "S1", true, true),
            (true, Holds::Partitions, false, "gw", true, false),
            (true, Holds::Partitions, false, "", true, false),
            (true, Holds::Partitions, true, "", false, true),
            (false, Holds::Partitions, false, "", false, true),
        ] {
            let questions = std::cell::RefCell::new(Vec::new());
            let ask = |question: &str, word: &str| {
                questions
                    .borrow_mut()
                    .push((question.to_owned(), word.to_owned()));
                Ok(word == typed)
            };
            let mut front = super::Command {
                yes,
                cache: None,
                output: &output,
                ask: &ask,
                version: "20261230t0800z".to_owned(),
            };
            let said = front.confirmed("gw", &[target(device, holds.clone())]);
            let case = format!("{device} {holds:?} {yes} {typed:?}");
            assert_eq!(said.is_ok(), confirms, "{case}");
            if let Err(error) = said {
                assert!(
                    atomos_error::said(&error).ends_with(
                        "which only S1 typed out confirms, and it was not typed \
                         (`erasure-unconfirmed`)"
                    ),
                    "{case}: {}",
                    atomos_error::said(&error)
                );
            }
            let questions = questions.into_inner();
            assert_eq!(!questions.is_empty(), asked, "{case}");
            if let Some((question, word)) = questions.first() {
                assert_eq!(
                    question,
                    "Installing gw anew erases everything on /dev/sdx; anything but its serial, \
                     S1, or Enter alone, writes nothing."
                );
                assert_eq!(word, "S1");
            }
        }
        // Nobody at the terminal: nothing written.
        let unattended =
            |question: &str, _: &str| Err(atomos_tui::Error::Unattended(question.to_owned()));
        let mut front = super::Command {
            yes: false,
            cache: None,
            output: &output,
            ask: &unattended,
            version: String::new(),
        };
        let refused = front
            .confirmed("gw", &[target(true, Holds::Partitions)])
            .expect_err("nobody");
        assert!(
            atomos_error::said(&refused).contains("there is no terminal or console to ask on"),
            "{}",
            atomos_error::said(&refused)
        );
        // A terminal that cannot be read is said as it is.
        let unreadable = |_: &str, _: &str| -> Result<bool, atomos_tui::Error> {
            Err(atomos_tui::Error::NotText("the confirmation".to_owned()))
        };
        front.ask = &unreadable;
        assert_eq!(
            atomos_error::said(
                &front
                    .confirmed("gw", &[target(true, Holds::Partitions)])
                    .expect_err("unread")
            ),
            "the confirmation is not UTF-8 text"
        );
    }

    #[test]
    fn the_project_s_certificates_are_read_from_its_keys_or_there_are_none() {
        // Requirement: the independent review of realuse-r4-1, finding 1 --
        // `atomos install` tells this project's installations by the
        // project's db certificate; none where it is not there or does not
        // read. Technique: partition -- the certificate, none, no
        // certificate in the file. Oracle: the test project's key.
        let directory = tempfile::tempdir().expect("a directory");
        let certificate = directory.path().join("secure-boot-db.crt");
        assert!(super::signers_in(&certificate).is_none());
        std::fs::write(&certificate, "not a certificate").expect("written");
        assert!(super::signers_in(&certificate).is_none());
        std::fs::write(&certificate, atomos_testkit::secure_boot::PROJECT.pem()).expect("written");
        assert!(super::signers_in(&certificate).is_some());
    }

    #[test]
    fn a_device_is_asked_for_where_a_serial_is_not_named_or_names_a_block_device() {
        // Requirement: §6b, a run that would stop to ask is refused before
        // the build where nobody is there to answer. Technique: partition
        // -- every disk a named file, one serial not named, one named a
        // device of characters. Oracle: the file's kind.
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("disk.raw");
        std::fs::write(&file, b"a disk").expect("written");
        let settings = atomos_settings::Settings::read(
            "hostname: gw\npools:\n  - pool: data\n    disks: [S1]\n",
        )
        .expect("settings");
        let named = |path: &std::path::Path| {
            std::collections::BTreeMap::from([("S1".to_owned(), path.to_path_buf())])
        };
        assert!(!super::onto_a_device(&settings, &named(&file)));
        assert!(super::onto_a_device(
            &settings,
            &std::collections::BTreeMap::new()
        ));
        // A character device is no disk.
        assert!(!super::onto_a_device(
            &settings,
            &named(std::path::Path::new("/dev/null"))
        ));
    }

    #[test]
    fn a_cache_that_cannot_be_made_stops_the_installation_before_a_disk_is_laid_out() {
        // Requirement: `atomos install` lays each disk out in the cache,
        // made its own; one that cannot be made is said (§6). Technique:
        // example, the cache under a file. Oracle: what is said.
        use atomos_installer::installation::FrontEnd as _;
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("a file");
        std::fs::write(&file, b"").expect("written");
        let cache = file.join("cache");
        let output = atomos_output::Output::new(false);
        let mut front = super::Command {
            yes: true,
            cache: Some(&cache),
            output: &output,
            ask: &atomos_tui::confirm,
            version: String::new(),
        };
        let said = atomos_error::said(&front.staging().expect_err("no cache"));
        assert!(
            said.starts_with(&format!(
                "making {}",
                cache.join("atomos-install").display()
            )),
            "{said}"
        );
    }

    #[test]
    fn this_machine_is_read_under_its_root_its_firmware_s_variables_and_its_mounts() {
        // Technique: example. Oracle: where the kernel and systemd keep them.
        let here = super::this_machine();
        assert_eq!(
            (here.root, here.efivars.place(), here.mounts),
            (
                std::path::Path::new("/"),
                std::path::Path::new("/sys/firmware/efi/efivars"),
                std::path::Path::new(atomos_mounts::MOUNTINFO)
            )
        );
    }

    #[test]
    fn a_disk_that_is_a_file_is_given_the_record_of_what_was_written_beside_it() {
        // Requirement: REQ-TESTIMAGE-11, an installed disk image held to what
        // its version keeps as a build's image is. Technique: equivalence
        // partitions -- disks named by any ending, a record that is not
        // there. Oracle: the files beside them, and the refusal's words.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let record = at.join("gw.manifest.json");
        std::fs::write(&record, "{\"packages\": []}").expect("written");
        let disks = [at.join("disk.raw"), at.join("second.img")];
        super::recorded_beside(&record, disks.iter().map(std::path::PathBuf::as_path))
            .expect("laid");
        for disk in &disks {
            assert_eq!(
                std::fs::read_to_string(disk.with_extension("manifest.json")).expect("beside"),
                "{\"packages\": []}"
            );
        }
        let gone = at.join("gone.manifest.json");
        let why =
            super::recorded_beside(&gone, std::iter::once(disks[0].as_path())).expect_err("unread");
        let said = format!("{why:#}");
        assert!(
            said.contains("gone.manifest.json, the record of the version written onto")
                && said.contains("disk.raw, beside it as")
                && said.ends_with("(os error 2)"),
            "{said}"
        );
        // A disk that is none of these lays nothing.
        super::recorded_beside(&gone, std::iter::empty()).expect("nothing to lay");
    }

    #[test]
    fn a_disk_no_serial_identifies_is_said_so_before_it_is_confirmed() {
        // R19-7 and the coordinator's rule: before the erasure's questions,
        // `atomos install` says plainly that no serial identifies a disk
        // installed as `--disk` names it, with every serial shown of it; a
        // disk its serial identifies is said nothing of here. The oracle is
        // the specification's wording.
        use atomos_installer::serial::Identification;
        let target = |member: u32, identification| atomos_installer::install::Target {
            pool: "data".to_owned(),
            member,
            partition: atomos_image::gpt::Guid::from_bytes([0; 16]),
            serial: format!("S{member}"),
            identification,
            path: std::path::PathBuf::from(format!("/dev/vd{member}")),
            bytes: 1 << 30,
            sector: atomos_image::sector::Size::Bytes512,
            device: true,
            numbers: (254, 16 * member),
            said: format!("vd{member}: 1.0\u{a0}GB"),
            holds: atomos_installer::contents::Holds::Nothing,
        };
        let targets = [
            target(1, Identification::BySerial),
            target(2, Identification::Unidentified { shown: Vec::new() }),
            target(
                3,
                Identification::Unidentified {
                    shown: vec![
                        "its USB bridge shows the serial B".to_owned(),
                        "udev names it ata-M_X in /dev/disk/by-id".to_owned(),
                    ],
                },
            ),
        ];
        assert_eq!(
            super::unidentified(&targets),
            [
                "No serial identifies /dev/vd2: it is the disk S2 only as --disk names it.",
                "No serial identifies /dev/vd3 as the disk S3: it is that disk only as --disk \
                 names it, and its USB bridge shows the serial B; udev names it ata-M_X in \
                 /dev/disk/by-id.",
            ]
        );
    }

    /// Verifies: REQ-CONFIG-724. Technique: error guessing -- an image
    /// named as the machine, a build given and its record beside it.
    /// Oracle: the interdiff review of 2026-12-31, finding 4 -- the
    /// installation's refusal, as without a build given, never the
    /// record's of a build from it.
    #[test]
    fn an_image_is_no_machine_to_install_with_a_build_given_either() {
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
        let uki = at.join("gw.efi");
        std::fs::write(&uki, "MZ").expect("a build");
        std::fs::write(
            at.join("gw.manifest.json"),
            "{\"built\": \"2026-12-31T12:00:00Z\", \"variables\": []}",
        )
        .expect("its record");
        let asked = crate::command_line::arguments::Command::Install {
            config: Some(image.clone()),
            settings: at.join("machine.yaml"),
            disks: Vec::new(),
            programs: crate::command_line::arguments::Programs::default(),
            cache: Some(at.join("cache")),
            keys: None,
            beside: None,
            for_another_machine: false,
            image: Some(uki),
            sector_size: None,
            unlocking: crate::command_line::arguments::Unlocking::default(),
        };
        let refused = atomos_error::said(
            super::command(&asked, true, &atomos_output::Output::new(false))
                .expect_err("no machine, a build given")
                .as_ref(),
        );
        assert!(
            refused.ends_with(&format!(
                "{} is no machine of a project: an installation is of a project's machine",
                image.display()
            )),
            "{refused}"
        );
    }

    /// A question a person answers by typing the machine's name, answered
    /// otherwise, writes nothing, and says so; typed, it goes on. Oracle:
    /// the refusal's words, as the installation beside another system asks.
    #[test]
    fn a_name_not_typed_confirms_nothing_and_nothing_is_written() {
        let output = atomos_output::Output::new(false);
        let answered = |answer: bool| {
            move |_: &str, _: &str| -> Result<bool, atomos_tui::Error> { Ok(answer) }
        };
        let refused = super::typed_by("Erase it?", "gw", &output, &answered(false))
            .expect_err("not confirmed");
        assert_eq!(
            atomos_error::said(refused.as_ref()),
            "not confirmed, and nothing has been written"
        );
        assert!(super::typed_by("Erase it?", "gw", &output, &answered(true)).is_ok());
    }

    /// A project of two machines is no installation, which is of one: the
    /// refusal counts them and asks for one. Oracle: the refusal's words.
    #[test]
    fn a_project_of_several_machines_is_refused_and_one_asked_for() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        std::fs::write(
            at.join(atomos_config::project::FILE),
            "name: x\nsites:\n  - name: here\n    timezone: UTC\n    people: 4\nmachines:\n  - name: gw\n    \
             instances: one\n  - name: db\n    instances: one\n",
        )
        .expect("a project");
        let asked = crate::command_line::arguments::Command::Install {
            config: Some(at.join(atomos_config::project::FILE)),
            settings: at.join("machine.yaml"),
            disks: Vec::new(),
            programs: crate::command_line::arguments::Programs::default(),
            cache: Some(at.join("cache")),
            keys: None,
            beside: None,
            for_another_machine: false,
            image: None,
            sector_size: None,
        };
        let refused = super::command(&asked, true, &atomos_output::Output::new(false))
            .expect_err("two machines");
        assert_eq!(
            atomos_error::said(refused.as_ref()),
            "an installation is of one machine, and this names 2: name the machine"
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
        let mut asked = crate::command_line::arguments::Command::Install {
            config: Some(image.clone()),
            settings: at.join("machine.yaml"),
            disks: Vec::new(),
            programs: crate::command_line::arguments::Programs::default(),
            cache: Some(at.join("cache")),
            keys: None,
            beside: None,
            for_another_machine: false,
            image: None,
            sector_size: None,
            unlocking: crate::command_line::arguments::Unlocking::default(),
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
        // write into a file, and nothing is built (decision 0141) -- its
        // settings, which name it, read first.
        std::fs::write(at.join("machine.yaml"), "hostname: gw\n").expect("its settings");
        std::fs::write(at.join("gw.atomos.yaml"), "target: vm\n").expect("a machine");
        atomos_config::recommended::write(at).expect("its choices written");
        let crate::command_line::arguments::Command::Install { config, .. } = &mut asked else {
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
                && refused.contains("atomos installer write gw.img")
                && refused.contains("nothing has been built or written"),
            "{refused}"
        );
        assert!(!at.join("gw.efi").exists(), "nothing built");
        // A machine whose vault opens at boot -- by its TPM, or by a
        // passphrase -- with the device's own key, which only atomos Setup
        // makes there as it installs it (decision 0258, D-20261224-0120),
        // and does not make yet (M8.30): refused, nothing built -- it would
        // open its vault at no start.
        for way in ["tpm", "passphrase"] {
            std::fs::write(
                at.join("gw.atomos.yaml"),
                format!(
                    "target: installation\nvault:\n  unlock: {way}\npools:\n  - name: data\n    \
                     disks: 1\n    encrypted: true\n    datasets:\n      - name: srv\n        \
                     path: /srv\n"
                ),
            )
            .expect("a machine");
            atomos_config::recommended::write(at).expect("its choices written");
            let refused = atomos_error::said(
                super::command(&asked, true, &atomos_output::Output::new(false))
                    .expect_err("a vault that opens at boot")
                    .as_ref(),
            );
            assert!(
                refused.contains("gw's vault opens at boot with the device's own key")
                    && refused.contains("open its vault at no start")
                    && refused.contains("05-setupbundle")
                    && refused.contains("06-setupseals")
                    && refused.contains("nothing has been written")
                    && refused.contains("`unbuilt-tpm-staging`"),
                "{way}: {refused}"
            );
            assert!(!at.join("gw.efi").exists(), "nothing built");
        }
        // Asked for another command, it says so.
        let other = crate::command_line::arguments::Command::Completion {
            shell: crate::command_line::arguments::ShellName::Bash,
        };
        assert!(super::command(&other, true, &atomos_output::Output::new(false)).is_err());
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
        let asked = crate::command_line::arguments::Command::Install {
            config: Some(at.join("gw.atomos.yaml")),
            settings: at.join("gw.settings.yaml"),
            disks: Vec::new(),
            programs: crate::command_line::arguments::Programs::default(),
            cache: Some(at.join("cache")),
            keys: None,
            beside: Some(at.join("missing.raw")),
            for_another_machine: false,
            image: None,
            sector_size: None,
            unlocking: crate::command_line::arguments::Unlocking::default(),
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
            "pools:\n  - name: data\n    disks: 1\n    datasets:\n      \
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
        let held = atomos_image::verity::write(&image, [1; 32]).expect("held");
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
                crate::command_line::arguments::Command::Install {
                    config: Some(at.join(format!("{name}.atomos.yaml"))),
                    settings: at.join(format!("{name}.settings.yaml")),
                    disks,
                    programs: crate::command_line::arguments::Programs::default(),
                    cache: Some(at.join("cache")),
                    keys: Some(keys.clone()),
                    beside,
                    for_another_machine: false,
                    image: Some(image),
                    sector_size: None,
                    unlocking: crate::command_line::arguments::Unlocking::default(),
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
        let mut without: atomos_json::Value = atomos_json::from_str(&kept).expect("JSON");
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

    /// What tells whether anything was written to the file at `path`: its
    /// length, the blocks it has on its file system, when it was last
    /// written, and its first four kibibytes -- a sparse disk of many
    /// gibibytes, which an installation that wrote anything to it would
    /// change.
    fn written_state(path: &std::path::Path) -> (u64, u64, i64, i64, Vec<u8>) {
        use std::os::unix::fs::MetadataExt as _;
        let metadata = std::fs::metadata(path).expect("there");
        let mut start = vec![0; 4096];
        std::io::Read::read_exact(&mut std::fs::File::open(path).expect("opened"), &mut start)
            .expect("read");
        (
            metadata.len(),
            metadata.blocks(),
            metadata.mtime(),
            metadata.mtime_nsec(),
            start,
        )
    }

    /// The project of the gateway `gw` in `at`, its pool `data` on two
    /// disks, S1 and S2, and a finished build of it: the build's UKI, and
    /// where it is.
    fn a_pool_of_two(at: &std::path::Path) -> (std::path::PathBuf, Vec<u8>) {
        for (file, text) in FINISHED {
            std::fs::write(at.join(file), text).expect("written");
        }
        std::fs::write(
            at.join("gw.atomos.yaml"),
            "pools:\n  - name: data\n    disks: 2\n    datasets:\n      - \
             name: srv\n        path: /srv\n",
        )
        .expect("written");
        std::fs::write(
            at.join("gw.settings.yaml"),
            "hostname: gw\npools:\n  - pool: data\n    disks: [S1, S2]\n",
        )
        .expect("written");
        atomos_config::recommended::write(at).expect("its choices written");
        let image = vec![7; 3 * atomos_image::verity::BLOCK];
        let held = atomos_image::verity::write(&image, [1; 32]).expect("held");
        let uki = crate::slot::tests::a_uki_of(
            atomos_image::uki::Section::Cmdline,
            &held.verity.cmdline(),
        );
        let system = [
            image.as_slice(),
            held.partition.as_slice(),
            b"MZ, systemd-boot".as_slice(),
        ];
        let gw = super::finished::tests::a_build(
            at,
            ("gw", "gw"),
            (&uki, system),
            crate::slot::tests::RECORDED,
        );
        std::fs::create_dir_all(at.join("keys")).expect("made");
        (gw, uki)
    }

    /// `atomos install` of the finished build `gw` of [`a_pool_of_two`] in
    /// `at` onto `first` and `second`, as root installs one: without
    /// asking, as under `--yes`.
    fn installed_onto_two(
        at: &std::path::Path,
        gw: &std::path::Path,
        [first, second]: [&std::path::Path; 2],
    ) -> Result<(), String> {
        let asked = crate::command_line::arguments::Command::Install {
            config: Some(at.join("gw.atomos.yaml")),
            settings: at.join("gw.settings.yaml"),
            disks: vec![
                format!("S1={}", first.display()),
                format!("S2={}", second.display()),
            ],
            programs: crate::command_line::arguments::Programs::default(),
            cache: Some(at.join("cache")),
            keys: Some(at.join("keys")),
            beside: None,
            for_another_machine: false,
            image: Some(gw.to_path_buf()),
            sector_size: None,
            unlocking: crate::command_line::arguments::Unlocking::default(),
        };
        super::command(&asked, true, &atomos_output::Output::new(false))
            .map_err(|error| atomos_error::said(error.as_ref()))
    }

    /// A disk of this machine that no source shows a serial of -- a loop
    /// device's, a software RAID's -- which admission refuses to anyone but
    /// root: a disk that shows its own serial is refused for it before
    /// root is asked (`atomos_installer::serial`). A machine with none
    /// fails the test, saying so.
    fn a_disk_no_serial_shows() -> std::path::PathBuf {
        use atomos_installer::serial::{Identification, Reader, Sources, identified};
        let unidentified = |disk: &std::path::Path| {
            atomos_installer::admission::Found::at(disk).is_ok_and(|found| {
                identified("S2", &found, &Sources::this(), Reader::Nobody).is_ok_and(
                    |identification| {
                        identification == Identification::Unidentified { shown: Vec::new() }
                    },
                )
            })
        };
        atomos_testkit::disks::disks_of_this_machine()
            .find(|disk| unidentified(disk))
            .expect(
                "a disk of this machine that shows no serial, which the refusal of root is \
                 shown on: a loop device does (losetup), and this machine has none",
            )
    }

    #[test]
    fn a_refusal_of_any_disk_comes_before_any_is_written_and_a_mended_one_is_written() {
        // State transition (decision 0133: every check before the first
        // byte; draft 0285's CLI-055: what would stop a command is checked
        // before its first step): the disks of a pool of two admitted
        // before either is written. The second refused -- by each refusal
        // of the admission's partition -- leaves the first as it was,
        // byte for byte, and the refusal names the second disk and its
        // pool; the second mended, both are written and read back.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let (gw, uki) = a_pool_of_two(at);
        let a_disk = |path: &std::path::Path| {
            std::fs::File::create(path)
                .and_then(|file| {
                    file.set_len(64 << 30)?;
                    std::os::unix::fs::FileExt::write_all_at(&file, b"there before", 0)
                })
                .expect("a disk");
        };
        let first = at.join("first.raw");
        a_disk(&first);
        let installed = |second: &std::path::Path| installed_onto_two(at, &gw, [&first, second]);
        let before = written_state(&first);
        let second = at.join("second.raw");
        let empty = at.join("empty.raw");
        std::fs::write(&empty, b"").expect("written");
        let fifo = at.join("fifo");
        atomos_syscall::fs::mknodat(
            atomos_syscall::fs::CWD,
            &fifo,
            atomos_syscall::fs::FileType::Fifo,
            atomos_syscall::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .expect("a FIFO");
        let mut refusals = vec![
            (second.clone(), format!("{} is not there", second.display())),
            (
                empty.clone(),
                format!("{} is an empty file", empty.display()),
            ),
            (
                fifo.clone(),
                format!("{} is neither a disk nor a file", fifo.display()),
            ),
            (
                at.to_path_buf(),
                format!("{} is neither a disk nor a file", at.display()),
            ),
        ];
        // Root writes any file and any disk: only where this is not root, a
        // file of a disk's size this user may only read -- admitted to be
        // written, not to be read -- and a disk of this machine, refused
        // with root asked first. The disk is one no source shows a serial
        // of, a loop device's: a disk that shows its own is refused for
        // its serial before root is asked (`atomos_installer::serial`).
        if !atomos_syscall::process::geteuid().is_root() {
            let fixed = at.join("fixed.raw");
            a_disk(&fixed);
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: the test closes the file it just made to provoke a refusal"
            )]
            std::fs::set_permissions(&fixed, std::os::unix::fs::PermissionsExt::from_mode(0o444))
                .expect("read-only");
            refusals.push((fixed.clone(), format!("cannot write {}", fixed.display())));
            let disk = a_disk_no_serial_shows();
            refusals.push((
                disk.clone(),
                format!("writing onto {} needs root", disk.display()),
            ));
        }
        for (second, refusal) in refusals {
            let why = installed(&second).expect_err("refused");
            assert!(
                why.starts_with(&format!("the disk S2 of the pool data: {refusal}"))
                    && why.contains("nothing has been written"),
                "{why}"
            );
            assert_eq!(
                written_state(&first),
                before,
                "{} was written",
                first.display()
            );
        }
        // One disk named for both members, by its name or by another name of
        // it -- a hard link: written twice, the second would be written over
        // the first.
        let hard = at.join("hard.raw");
        atomos_testkit::links::hard(&first, &hard).expect("a hard link");
        for second in [&first, &hard] {
            let why = installed(second).expect_err("named twice");
            assert!(
                why.starts_with(&format!(
                    "{} is the disk {} is, named for both S1 and S2: a disk is one member of one \
                     pool",
                    second.display(),
                    first.display()
                )),
                "{why}"
            );
            assert_eq!(
                written_state(&first),
                before,
                "{} was written",
                first.display()
            );
        }
        // Mended: both written, and each holds what was built.
        a_disk(&second);
        installed(&second).expect("installed onto both disks");
        for disk in [&first, &second] {
            assert_eq!(atomos_image::read::image(disk).expect("read").uki, uki);
        }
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
            settings.sockets_named(),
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
