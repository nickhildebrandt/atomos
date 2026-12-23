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

use anyhow::{Context as _, Result};
use atomos_installer::install::{
    Destination, ID_ON_THE_ESP, SETTINGS_ON_THE_ESP, Target, gibibytes,
};
use atomos_installer::installation::{Disks, FrontEnd, Here, Image};
use atomos_output::Output;

use crate::{Wanted, Where, build, reading, vault};

mod beside;
pub(crate) mod finished;
mod firmware;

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
        setup,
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
        setup: setup.as_ref(),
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
/// says so, whose hardware is not held to the image here: by the
/// installer's one installation ([`atomos_installer::installation`]), as
/// atomos Setup installs, the operator asked before anything is written.
///
/// # Errors
///
/// What stops it, said before anything is written where it can be: a build
/// that fails, settings that do not fit the image, a disk not found, too
/// small or not confirmed, a machine that does not carry the image, a
/// version not proven -- or what went wrong writing one.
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
    // Read again by the build, held there to who names the machine, and by
    // the installation, held there to the image.
    let (settings, machine) = crate::machine::installed(settings_at, name)?;
    let named = named_disks(named)?;
    // Before the build, which takes minutes: a run that would stop to ask,
    // with nobody there to answer, is refused now (§6b).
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
    // And each disk found -- waited for where udev has not recorded it yet
    // -- and held to being one, as the installation holds it again once
    // the image is there.
    let mut front = Command {
        yes,
        cache: asked.cache,
        output,
    };
    let named = atomos_installer::installation::located(
        &settings,
        (&this_machine(), &named),
        &mut front,
        output,
    )?;
    atomos_installer::install::targets(&settings, &named, files)?;
    let built = match given {
        Some(uki) => uki.to_path_buf(),
        None => image(place, asked, yes, output)?,
    };
    // And the system for every disk's slot A, which the build wrote beside
    // the UKI and its command line names (decision 0061).
    let (uki, slot) = crate::slot::read(&built)?;
    // What the image declares, derived as the build derives what it writes
    // into the image for atomos Setup, and what it needs of a machine as the
    // build recorded it.
    let declared = atomos_modules::setup::declared(&config);
    let needs = crate::doctor::needs(&built)?;
    let settings_text = crate::reading::hand_written(settings_at)?;
    let proof_at = built.with_extension(crate::placing::PROOF);
    let installed = atomos_installer::installation::installed(
        &Image {
            declared: &declared,
            needs: &needs,
            uki: (&built, &uki),
            system: slot.in_its_slot(),
        },
        (
            atomos_installer::installation::Settings {
                at: settings_at,
                text: &settings_text,
            },
            proving(&config, &proof_at),
        ),
        (
            &this_machine(),
            Disks {
                named: &named,
                files,
                another,
            },
        ),
        &mut front,
        output,
    )?;
    output.summary(&installed.summary());
    Ok(())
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
    ) -> atomos_installer::Result<()> {
        // The hardware the settings select, said where it is not this
        // machine's: installed from the build PC onto a disk it carries to
        // the machine, nothing of the selection was found here (decision
        // 0133).
        selection_said(self.output, settings, whose, Path::new("/"));
        Ok(())
    }

    fn confirmed(&mut self, machine: &str, targets: &[Target]) -> atomos_installer::Result<()> {
        if targets.iter().any(|target| target.device) && !self.yes {
            confirmed(machine, targets, self.output)
                .map_err(|error| atomos_installer::Error::FrontEnd(error.into()))?;
        }
        Ok(())
    }

    fn staging(&mut self) -> atomos_installer::Result<(PathBuf, &'static str)> {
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
        processor: atomos_hardware::cpuid::capabilities(),
        efivars: Path::new(atomos_init::esp::EFIVARS),
        mounts: Path::new(atomos_mounts::MOUNTINFO),
    }
}

/// Who proves the version of a machine of `config` that takes updates
/// (decision 0078): its project and the administrators it admits, the
/// manifest beside the UKI at `at`; nobody for one that takes none.
fn proving<'a>(
    config: &'a atomos_config::schema::Config,
    at: &'a Path,
) -> Option<atomos_installer::installation::Proving<'a>> {
    config
        .published
        .as_ref()
        .map(|published| atomos_installer::installation::Proving {
            project: &published.project,
            verifier: atomos_update::verifier::Ed25519 {
                administrators: &published.administrators,
            },
            at,
        })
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

/// The manifest the build at `built` wrote beside its UKI, `uki` -- `proof`,
/// as its system of `version` carries it ([`crate::slot::Slot`]) -- that
/// proves the version, for a machine of `config` that takes updates
/// (decision 0078), held as every installation holds it
/// ([`atomos_installer::installation::proven`]); nothing for one that
/// takes none. An installation copies it onto every disk beside the UKI
/// and never signs: the machine holds no administrator's key, and root
/// never builds.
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
    let at = built.with_extension(crate::placing::PROOF);
    Ok(atomos_installer::installation::proven(
        &config.name.value,
        (built, uki),
        (version, proof),
        proving(config, &at),
    )?)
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

#[cfg(test)]
mod tests {
    use super::named_disks;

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
    fn a_machine_that_takes_updates_is_proven_by_its_project_s_administrators() {
        // Requirement: decision 0078, as the installer's hold asks it
        // (`atomos_installer::installation::proven`). Technique: example
        // of each -- published and not. Oracle: the configuration's
        // `published` block.
        let mut config =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
        let at = std::path::Path::new("/srv/gw.update-manifest");
        assert!(super::proving(&config, at).is_none());
        config.published = Some(atomos_config::schema::update::Published {
            project: "office".to_owned(),
            at: atomos_config::error::Location { line: 1, column: 1 },
            administrators: Vec::new(),
            recovery: None,
            brake: atomos_brake::limits::Limits::default(),
        });
        let proving = super::proving(&config, at).expect("published");
        assert_eq!((proving.project, proving.at), ("office", at));
        let here = super::this_machine();
        assert_eq!(
            (here.root, here.efivars, here.mounts),
            (
                std::path::Path::new("/"),
                std::path::Path::new("/sys/firmware/efi/efivars"),
                std::path::Path::new(atomos_mounts::MOUNTINFO)
            )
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
            setup: None,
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
            setup: None,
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
                atomos_cli::arguments::Command::Install {
                    config: Some(at.join(format!("{name}.atomos.yaml"))),
                    settings: at.join(format!("{name}.settings.yaml")),
                    disks,
                    init: None,
                    keyring: None,
                    dyndns: None,
                    node: None,
                    pools: None,
                    setup: None,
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
