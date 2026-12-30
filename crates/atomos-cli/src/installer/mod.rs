// SPDX-License-Identifier: Apache-2.0

//! `atomos installer write`: the project's installer medium, onto a stick or
//! a disk, or into a file standing for one ([decision 0133], Q-324) -- or a
//! virtual machine's disk, into a file as the one raw image every hypervisor
//! imports ([`virtual_disk`], decision 0141, Q-427).
//!
//! Every delivery goes through the installer, which lays a disk out for the
//! disk it is written onto: an installation's disks (`atomos install`), the
//! medium a machine is installed from, and a virtual machine's disk, this.
//! The medium is the
//! project's: every machine of it whose target is an installation, each its
//! finished build -- held to its record, and its UKI to the project's db
//! certificate, before a byte is written -- its system on partitions of its
//! own beside the ESP, its UKI and its settings on the ESP, and an entry
//! of its own in systemd-boot's menu ([`atomos_image::installer`]). The
//! entry chosen starts the machine's UKI in atomos Setup's profile
//! (decision 0260), and Setup installs the machine onto the disks its
//! settings name, by their serials (M8.29): the settings `--settings` gives
//! each machine, held to its configuration as Setup holds them
//! ([`atomos_installer::installation::settings_read`]) before anything is
//! opened. It is laid out in the logical sectors of the disk it goes onto,
//! 512 bytes or 4096, as the kernel says them of the device, or as
//! `--sector-size` says them of a file.
//!
//! **One boot loader trusted by every machine.** The firmware starts one
//! systemd-boot from the medium, and each machine's firmware trusts what
//! the project's db key signed (Q-405): the key `atomos init` made, which
//! every machine of the project takes a copy of. A project whose machines'
//! db certificates differ has no loader all of them start, and is refused,
//! naming them.
//!
//! Writing onto a device is the installer's one way
//! ([`atomos_installer::device`]):
//! opened by its own name, root, a whole disk, in use by nothing, large
//! enough, named -- its name, maker, model, size, serial -- and confirmed by
//! typing its name, or with `--yes=<name>`, before the first byte.
//!
//! [decision 0133]: ../../../../docs/decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error};
use atomos_config::schema::Target;
use atomos_image::installer::{Carried, Menu};
use atomos_image::sector;
use atomos_installer::device::{Laid, Onto};
use atomos_installer::held::Held;
use atomos_output::{Output, Summary};
use atomos_vault::administrator::PrivateKey;

use crate::command_line::arguments::Medium;
use crate::install::finished;
use crate::reading::{self, Place};

mod virtual_disk;

/// `atomos installer <verb>`, as the command line asks it; `yes`, whether
/// nobody is there, and the device's name `--yes` was given.
///
/// # Errors
///
/// As [`write()`].
pub(crate) fn command(
    what: &Medium,
    yes: (bool, Option<&str>),
    output: &Output,
) -> Result<(), Error> {
    match what {
        Medium::Write {
            destination,
            config,
            images,
            keys,
            settings,
            cache,
            sector_size,
        } => write(
            destination,
            (config.as_deref(), images.as_deref(), keys.as_ref()),
            (settings, cache.as_ref(), *sector_size),
            yes,
            output,
        ),
    }
}

/// One machine the medium carries, as read before it is laid out.
struct Read {
    /// Its name.
    name: String,
    /// Its build, its system found and measured but not read.
    built: crate::slot::Described,
    /// Its settings, as they were held to its configuration.
    settings: String,
    /// Its version signed for its writer, which takes it from the stick
    /// into the machine installed (Q-471): none for a machine that takes no
    /// updates.
    signed: Option<crate::publish::stick::Signed>,
}

/// The installer medium of the project `config` names, every machine of it
/// installed from a medium, from the finished builds in `images`, written
/// onto `destination` -- or, where `config` names a virtual machine, its
/// disk ([`virtual_disk::write`]).
///
/// # Errors
///
/// Why it was not written, said before anything was: no project, no machine
/// to install, a machine's settings not given or not fitting it, what is at
/// `destination`, a device not confirmed, a build its record or the db
/// certificate does not hold, machines whose db certificates differ -- or
/// what went wrong while it was written, naming how far it got.
fn write(
    destination: &Path,
    (config, images, keys): (Option<&Path>, Option<&Path>, Option<&PathBuf>),
    (settings, cache, files): (&[String], Option<&PathBuf>, Option<sector::Size>),
    yes: (bool, Option<&str>),
    output: &Output,
) -> Result<(), Error> {
    let (project, machines, settings) = match delivered(config)? {
        Delivered::Medium(project, machines) => {
            // Each installed onto a computer's disks, as `atomos install`
            // installs one: refused where nothing would seal its vault.
            for machine in &machines {
                crate::install::keyed_by_setup_alone(&machine.name, &machine.config)?;
            }
            let settings = settings_of(&machines, settings)?;
            (project, machines, settings)
        }
        Delivered::Virtual(machine) => {
            if let Some(given) = settings.first() {
                anyhow::bail!(
                    "--settings {given} names a machine a medium installs, and {} is a virtual \
                     machine, whose disk carries no settings: its build binds them -- `atomos \
                     build {} --settings <file>` -- and nothing has been written",
                    machine.name,
                    machine.name
                );
            }
            // Named as a raw disk's file, before the destination is opened:
            // a device's name -- which is none -- is refused as no raw
            // disk's file, never asked root for.
            virtual_disk::named(destination, &machine.name)?;
            let onto = Onto::opened(destination, files)?;
            return virtual_disk::write(
                (onto, destination),
                &machine,
                (images.unwrap_or(Path::new(".")), keys),
                yes,
                output,
            );
        }
    };
    raw_or_none(destination)?;
    let onto = Onto::opened(destination, files)?;
    asked(
        (onto.device().map(Named::of), destination),
        Asked::BeforeReading,
        yes,
        output,
    )?;
    let images = images.unwrap_or(Path::new("."));
    let mut read = Vec::with_capacity(machines.len());
    for (machine, settings) in machines.iter().zip(settings) {
        read.push(read_of(
            (machine, settings),
            (images, keys),
            (&onto, destination),
            output,
        )?);
    }
    // One administrator's key signs every machine's version, its passphrase
    // asked once at most (CLI-030), and only where a machine takes updates;
    // without the key the stick installs, and brings no update.
    let asking = crate::vault::Asking::new(yes.0);
    let signed = signed_versions(
        &machines,
        images,
        &mut || crate::vault::administrator_key_if_there(&asking),
        output,
    )?;
    for (one, signed) in read.iter_mut().zip(signed) {
        one.signed = signed;
    }
    laid_out_and_written(&project, &read, (onto, destination), (cache, yes), output)
}

/// The medium of the machines `read`, of the project at `project`, laid out
/// and written onto `onto`, at `destination`, through what each build's
/// files were opened as when they were verified -- once the device is
/// confirmed -- read back, and said.
///
/// # Errors
///
/// Machines whose db certificates differ, a device not confirmed, a build's
/// file that changed after it was verified, or what went wrong writing it.
fn laid_out_and_written(
    project: &Path,
    read: &[Read],
    (onto, destination): (Onto, &Path),
    (cache, yes): (Option<&PathBuf>, (bool, Option<&str>)),
    output: &Output,
) -> Result<(), Error> {
    one_db_certificate(read)?;
    let signed: Vec<Vec<(&str, &[u8])>> = read
        .iter()
        .map(|machine| {
            machine.signed.as_ref().map_or_else(Vec::new, |signed| {
                std::iter::once((atomos_update::source::MANIFEST, signed.manifest.as_slice()))
                    .chain(
                        signed
                            .approval
                            .iter()
                            .map(|(file, approval)| (file.as_str(), approval.as_slice())),
                    )
                    .collect()
            })
        })
        .collect();
    let carried: Vec<Carried<'_>> = read
        .iter()
        .zip(&signed)
        .map(|(machine, signed)| Carried {
            machine: &machine.name,
            uki: &machine.built.uki,
            version: &machine.built.version,
            loader: &machine.built.loader,
            settings: machine.settings.as_bytes(),
            image: machine.built.image.bytes,
            verity: machine.built.verity.bytes,
            signed,
        })
        .collect();
    let files: Vec<[&Held; 2]> = read
        .iter()
        .map(|machine| [&machine.built.image, &machine.built.verity])
        .collect();
    let menu = Menu::of(&carried);
    let medium = atomos_image::installer::Medium {
        sector: onto.sector(),
        guid: atomos_image::gpt::Guid::from_bytes(drawn()?),
        esp: atomos_image::gpt::Guid::from_bytes(drawn()?),
        carried: &carried,
        menu: &menu,
        whole: onto.whole(),
    };
    let laid = Laid::medium(&medium, &files)?;
    asked(
        (onto.device().map(Named::of), destination),
        Asked::BeforeWriting,
        yes,
        output,
    )?;
    let started = std::time::Instant::now();
    let device = onto.device().is_some();
    // Made only where a device is written over: a file is written into
    // as it is.
    let beside = || {
        crate::install::written_beside(cache).map_err(|error| atomos_installer::Error::Said {
            why: "making the directory a device's image is laid out in".to_owned(),
            source: Some(error.into()),
        })
    };
    let (said, written_to) = onto.written(destination, ("medium", &laid), beside, output)?;
    read_back(&written_to, destination, &carried)?;
    output.summary(&written(
        &project.display().to_string(),
        &carried,
        (&said, medium.sector, laid.bytes(), device),
        started.elapsed(),
    ));
    Ok(())
}

/// When writing over a device is asked of the person there.
#[derive(Clone, Copy)]
enum Asked {
    /// Before the first step that reads a build: a run that would stop to
    /// ask, with nobody there to answer, is refused now rather than halfway
    /// (§6b), and one under `--yes` held to the name it was given.
    BeforeReading,
    /// Once the medium is laid out, everything that would stop it found
    /// first: the person there types the device's name.
    BeforeWriting,
}

/// Writing over `device`, at `destination`, confirmed `when`: under `--yes`
/// by the name it was given, and otherwise by the person there. A file is
/// written without asking, and a name `--yes` was given for one refused.
///
/// # Errors
///
/// As [`confirmed`]; nobody there to ask; a name given for a file.
fn asked(
    (device, destination): (Option<Named<'_>>, &Path),
    when: Asked,
    yes: (bool, Option<&str>),
    output: &Output,
) -> Result<(), Error> {
    match (device, yes, when) {
        (Some(_), (false, _), Asked::BeforeReading) if !atomos_tui::attended() => Err(
            atomos_tui::Error::Unattended(format!("writing over {}", destination.display())).into(),
        ),
        (Some(device), (true, _), Asked::BeforeReading)
        | (Some(device), (false, _), Asked::BeforeWriting) => {
            confirmed(device, yes, output, &atomos_tui::confirm)
        }
        (None, (_, Some(name)), Asked::BeforeReading) => anyhow::bail!(
            "--yes={name} names a device to write over, and {} is a file: nothing has been \
             written",
            destination.display()
        ),
        _ => Ok(()),
    }
}

/// A device as writing over it is confirmed: where it was opened, its name
/// as the kernel gives it, `sdc`, and what it is as a person recognises it
/// ([`atomos_installer::device::Device`]).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Named<'a> {
    /// Where it was opened.
    pub(crate) path: &'a Path,
    /// Its name as the kernel gives it.
    pub(crate) name: &'a str,
    /// Its maker, model, size and serial, and whether it comes out.
    pub(crate) said: &'a str,
}

impl<'a> Named<'a> {
    /// The device `device`, as it is confirmed.
    pub(crate) fn of(device: &'a atomos_installer::device::Device) -> Self {
        Self {
            path: device.path(),
            name: device.name(),
            said: device.said(),
        }
    }
}

/// Writing over `device` confirmed by its name: given as `--yes`'s value
/// where `yes` says nobody is there to ask -- `named`, which has to be it --
/// and otherwise typed, it said as a person recognises it, as `ask` asks it
/// ([`atomos_tui::confirm`], at the terminal).
///
/// # Errors
///
/// Under `--yes`, no name or another; at a terminal, another typed, or
/// nobody there to type it.
pub(crate) fn confirmed(
    device: Named<'_>,
    (yes, named): (bool, Option<&str>),
    output: &Output,
    ask: &dyn Fn(&str, &str) -> Result<bool, atomos_tui::Error>,
) -> Result<(), Error> {
    let Named { path, name, said } = device;
    if yes {
        return match named {
            Some(given) if given == name => Ok(()),
            Some(given) => anyhow::bail!(
                "--yes={given} names another disk than {}, which is {name} ({said}): nothing has \
                 been written",
                path.display()
            ),
            None => anyhow::bail!(
                "writing over {} ({name}: {said}) is confirmed by its name, under --yes as well: \
                 --yes={name} -- nothing has been written",
                path.display()
            ),
        };
    }
    let confirmed = output.suspended(|| {
        ask(
            &format!(
                "Everything on {} -- {name}: {said} -- will be overwritten.",
                path.display()
            ),
            name,
        )
    })?;
    if !confirmed {
        anyhow::bail!(
            "not confirmed, and nothing has been written to {}",
            path.display()
        );
    }
    Ok(())
}

/// A machine the medium carries, as its project lists it.
#[derive(Clone)]
struct Installed {
    /// Where it is: its project and its file.
    place: Place,
    /// Its name.
    name: String,
    /// Its configuration, assembled.
    config: atomos_config::schema::Config,
}

/// Each machine of `machines`' settings, in their order, from `given` --
/// `--settings <machine>=<file>`, each machine once -- read and held to the
/// machine's configuration as atomos Setup holds them when it installs it,
/// where that needs no disk
/// ([`atomos_installer::installation::settings_read`]): the disks Setup,
/// started from the medium for that machine, installs it onto.
///
/// # Errors
///
/// A value that is no `<machine>=<file>`, a machine named twice or one the
/// medium does not carry, a machine it carries named by none, or settings
/// that do not read or do not fit their machine: said before anything is
/// opened.
fn settings_of(machines: &[Installed], given: &[String]) -> Result<Vec<String>, Error> {
    let carried = || {
        machines
            .iter()
            .map(|machine| machine.name.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut named: BTreeMap<&str, &Path> = BTreeMap::new();
    for one in given {
        let (machine, file) = one
            .split_once('=')
            .filter(|(machine, file)| !machine.is_empty() && !file.is_empty())
            .with_context(|| {
                format!("--settings {one:?}: it is <machine>=<file> -- nothing has been written")
            })?;
        if !machines.iter().any(|installed| installed.name == machine) {
            anyhow::bail!(
                "--settings names {machine}, which is no machine this medium carries -- it \
                 carries {} -- and nothing has been written",
                carried()
            );
        }
        if named.insert(machine, Path::new(file)).is_some() {
            anyhow::bail!("--settings names {machine} twice, and nothing has been written");
        }
    }
    machines
        .iter()
        .map(|machine| {
            let Some(at) = named.get(machine.name.as_str()) else {
                anyhow::bail!(
                    "{} is given no settings, and atomos Setup installs a machine from the medium \
                     onto the disks its settings name: give --settings <machine>=<file> for each \
                     of {} -- nothing has been written",
                    machine.name,
                    carried()
                );
            };
            let whose = || {
                format!(
                    "the settings of {}, which the medium carries -- nothing has been written",
                    machine.name
                )
            };
            let text = crate::reading::hand_written(at).with_context(whose)?;
            atomos_installer::installation::settings_read(
                atomos_installer::installation::Settings { at, text: &text },
                &atomos_modules::setup::declared(&machine.config),
            )
            .with_context(whose)?;
            Ok(text)
        })
        .collect()
}

/// A medium's destination, `destination`, held to its ending: a medium is a
/// raw disk, so it is never named for another disk image's format
/// ([`atomos_image::raw::named_for_another`], decision 0141).
///
/// # Errors
///
/// A file named for another format, said before anything is opened.
fn raw_or_none(destination: &Path) -> Result<(), Error> {
    match atomos_image::raw::named_for_another(destination) {
        Some(format) => anyhow::bail!(
            "{} ends as a {format} disk image's file, and a medium is a raw disk: a hypervisor \
             or qemu-img would read it as no {format} -- name it with .img or .raw -- nothing \
             has been written",
            destination.display()
        ),
        None => Ok(()),
    }
}

/// What `atomos installer write` delivers.
enum Delivered {
    /// The installer medium of the project, its file, of the machines it
    /// installs from a medium, in its order.
    Medium(PathBuf, Vec<Installed>),
    /// A virtual machine's disk (decision 0141).
    Virtual(Box<Installed>),
}

/// What `config` names delivered: a virtual machine named alone -- or the
/// one machine of its project -- its disk; otherwise the project's medium,
/// every machine of it installed from a medium, in its order, each with its
/// configuration as assembled.
fn delivered(config: Option<&Path>) -> Result<Delivered, Error> {
    let named = reading::places(config)?;
    let Some(Place::Machine { project, .. }) = named.first() else {
        anyhow::bail!(
            "{} is no machine of a project: an installer medium is a project's, carrying every \
             machine it installs, and a virtual machine's disk a machine's of one",
            config.unwrap_or(Path::new(".")).display()
        );
    };
    // The project's places and its machines assembled are both its list of
    // machines, in its order: every one, assembled once with the others.
    let mut machines: Vec<Installed> = project
        .places()
        .into_iter()
        .zip(project.machines()?)
        .map(|(place, machine)| Installed {
            place,
            name: machine.name.clone(),
            config: machine.config.clone(),
        })
        .collect();
    if let [Place::Machine { name, .. }] = &named[..]
        && let Some(at) = machines
            .iter()
            .position(|machine| machine.name == *name && machine.config.target.value == Target::Vm)
    {
        return Ok(Delivered::Virtual(Box::new(machines.swap_remove(at))));
    }
    machines.retain(|machine| machine.config.target.value != Target::Vm);
    if machines.is_empty() {
        anyhow::bail!(
            "{} installs no machine from a medium: each of its machines is a virtual machine, \
             whose disk is written by naming it -- `atomos installer write <machine>.img \
             <machine>`, the one raw image every hypervisor imports (decision 0141)",
            project.display()
        );
    }
    Ok(Delivered::Medium(project.file().to_owned(), machines))
}

/// The machine `installed`, read from its finished build in `images` --
/// held to its record, and its UKI to the db certificate in `keys` or its
/// own -- and refused where it is the file the medium is written over,
/// `onto` at `destination`; carrying `settings`, held to it already.
fn read_of(
    (Installed { place, name, .. }, settings): (&Installed, String),
    (images, keys): (&Path, Option<&PathBuf>),
    (onto, destination): (&Onto, &Path),
    output: &Output,
) -> Result<Read, Error> {
    let image = images.join(format!("{name}.efi"));
    let built = finished::Build::of(place, &image, keys, output)?;
    not_the_build(onto, destination, &image)?;
    Ok(Read {
        name: name.clone(),
        built: crate::slot::described(&image, built)?,
        settings,
        signed: None,
    })
}

/// What a stick written without the administrator's key says, once.
const NO_KEY: &str = "No administrator key is here: the stick installs its machines, and brings no \
                      update to a machine that runs -- written with the key, it brings both";

/// Each of `machines`' versions in `images` signed for its stick
/// ([`signed_for_the_stick`]), by the key `key` opens -- the
/// administrator's, opened once for them all and only where a machine takes
/// updates, its passphrase asked once (CLI-030). Where the person has no
/// key, none is signed and the stick installs, which is said in one line
/// ([`NO_KEY`]): a machine that runs takes nothing unsigned.
///
/// # Errors
///
/// What [`signed_for_the_stick`] refuses, and a key there that does not
/// open.
fn signed_versions(
    machines: &[Installed],
    images: &Path,
    key: &mut dyn FnMut() -> Result<Option<PrivateKey>, Error>,
    output: &Output,
) -> Result<Vec<Option<crate::publish::stick::Signed>>, Error> {
    let mut opened: Option<Option<PrivateKey>> = None;
    let mut signed = Vec::with_capacity(machines.len());
    for installed in machines {
        if installed.config.published.is_none() {
            signed.push(None);
            continue;
        }
        if opened.is_none() {
            let had = key()?;
            if had.is_none() {
                output.note(NO_KEY);
            }
            opened = Some(had);
        }
        signed.push(match opened.as_ref().and_then(Option::as_ref) {
            Some(key) => Some(signed_for_the_stick(installed, images, key, output)?),
            None => None,
        });
    }
    Ok(signed)
}

/// The version of `installed` in `images` signed for its stick with `key`
/// -- the administrator's, which `atomos publish` signs with -- as a
/// publication signs it ([`crate::publish::stick::for_the_stick`]), its
/// store beside its own keys, where `atomos publish` and `atomos approve`
/// keep and find it: never beside `--keys`, which names the db certificate
/// every machine of the medium shares, as each machine counts its own
/// versions.
///
/// # Errors
///
/// What [`crate::publish::stick::for_the_stick`] refuses.
fn signed_for_the_stick(
    installed: &Installed,
    images: &Path,
    key: &PrivateKey,
    output: &Output,
) -> Result<crate::publish::stick::Signed, Error> {
    let keys = installed.place.keys();
    let uki = images.join(format!("{}.efi", installed.name));
    crate::publish::stick::for_the_stick(&installed.place, (&uki, &keys), key, output)
}

/// Refused where the machines' UKIs are held to different db certificates:
/// the medium starts one boot loader, which every machine's firmware has to
/// trust (Q-405).
fn one_db_certificate(read: &[Read]) -> Result<(), Error> {
    let Some(first) = read.first() else {
        return Ok(());
    };
    let others: Vec<&str> = read
        .iter()
        .filter(|machine| machine.built.certificate != first.built.certificate)
        .map(|machine| machine.name.as_str())
        .collect();
    if !others.is_empty() {
        anyhow::bail!(
            "{} and {} are signed by different Secure Boot db keys, and a medium starts one boot \
             loader, which every machine's firmware has to trust: give every machine of the \
             project the project's db key, as `atomos init` made it (Q-405) -- nothing has been \
             written",
            first.name,
            others.join(", ")
        );
    }
    Ok(())
}

/// Refused where what the medium -- or a virtual machine's disk -- is
/// written over, `onto` at `destination`, is a file of the finished build at
/// `built` -- its UKI, its system, its verity partition, its boot loader,
/// its record or its list of members -- which writing over it would destroy
/// as it is read.
fn not_the_build(onto: &Onto, destination: &Path, built: &Path) -> Result<(), Error> {
    use std::os::unix::fs::MetadataExt as _;
    let Some(there) = onto.identity()? else {
        return Ok(());
    };
    let files = [
        built.to_path_buf(),
        built.with_extension("root.raw"),
        built.with_extension("root-verity.raw"),
        built.with_extension("loader.efi"),
        built.with_extension("manifest.json"),
    ];
    if let Some(file) = files
        .iter()
        .find(|file| std::fs::metadata(file).is_ok_and(|file| (file.dev(), file.ino()) == there))
    {
        anyhow::bail!(
            "{} is {}, of a build it is written from, and nothing has been written: name \
             another file",
            destination.display(),
            file.display()
        );
    }
    Ok(())
}

/// The medium at `at` read back (§7) through `written`, what it was written
/// through: systemd-boot of the first machine where the firmware looks, its
/// menu, and every machine's UKI, the entry that starts its Setup and its
/// settings where Setup reads them.
fn read_back(written: &std::fs::File, at: &Path, carried: &[Carried<'_>]) -> Result<(), Error> {
    let length = std::io::Seek::seek(&mut &*written, std::io::SeekFrom::End(0))
        .and_then(|length| {
            std::io::Seek::rewind(&mut &*written)?;
            Ok(length)
        })
        .with_context(|| format!("reading {} back", at.display()))?;
    let esp = atomos_image::read::esp_from_reader(written, length, at)
        .with_context(|| format!("reading {} back", at.display()))?;
    let file = |path: &str| {
        esp.files
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(path))
            .map(|(_, contents)| contents.as_slice())
    };
    let menu = atomos_image::installer::Menu::of(carried);
    let loader = carried.first().map(|first| first.loader);
    if file(atomos_image::disk::BOOT_FILE) != loader
        || file(atomos_image::installer::LOADER_CONF) != Some(menu.conf.as_bytes())
    {
        anyhow::bail!(
            "{} does not start systemd-boot where the firmware looks, or not with the menu of \
             its machines",
            at.display()
        );
    }
    for (one, entry) in carried.iter().zip(&menu.entries) {
        let image = atomos_image::installer::boot_image(one.machine, one.version);
        if file(&image) != Some(one.uki)
            || file(&atomos_image::installer::entry(one.machine)) != Some(entry.as_bytes())
            || file(&atomos_image::installer::settings(one.machine)) != Some(one.settings)
            || one.signed.iter().any(|(name, bytes)| {
                file(&atomos_image::installer::signed(one.machine, name)) != Some(*bytes)
            })
        {
            anyhow::bail!(
                "{} does not start what was built of {}: its ESP holds another UKI at {image}, \
                 another entry than the one starting its Setup, settings other than its own, or \
                 not the version signed for it",
                at.display(),
                one.machine
            );
        }
    }
    Ok(())
}

/// What `atomos installer write` says when it is done: the project, each
/// machine and its version, where the medium went, of which sectors and how
/// large, how it starts, and how long it took. A file is laid out for a
/// disk of exactly its size, which is said: a stick is written by naming its
/// device, for which the medium is laid out whole.
fn written(
    project: &str,
    carried: &[Carried<'_>],
    (onto, sector, bytes, device): (&str, sector::Size, u64, bool),
    took: std::time::Duration,
) -> Summary {
    let mut summary = Summary::new("Installer medium written");
    summary.row(["Project", project]);
    let machines: Vec<String> = carried
        .iter()
        .map(|one| format!("{} {}", one.machine, one.version))
        .collect();
    summary.row(["Machines".to_owned(), machines.join(", ")]);
    summary.row(["Written to", onto]);
    summary.row([
        "Laid out in".to_owned(),
        format!(
            "{sector} sectors, {}",
            if device {
                "as the disk it is on answers"
            } else {
                "as said of the file"
            }
        ),
    ]);
    summary.row(["Took", &atomos_output::duration(took)]);
    let first = carried.first().map_or("", |first| first.machine);
    let menu = format!(
        "systemd-boot's menu of the machines, each starting atomos Setup, which installs it onto \
         the disks its settings name -- the one chosen, {first} highlighted, and none where \
         none is: the menu waits"
    );
    summary.row([
        "Starts".to_owned(),
        if device {
            format!("{menu}; flushed, it may be removed now")
        } else {
            format!(
                "{menu}, from a disk of exactly {} -- the table's backup at its end: write a \
                 stick or a disk by naming its device, which the medium is laid out for",
                atomos_output::size(bytes)
            )
        },
    ]);
    summary
}

/// Sixteen bytes of randomness, for an identifier: the policy's (decision
/// 0074). A medium's disk and ESP are drawn, as two media are two disks.
fn drawn() -> Result<[u8; 16], Error> {
    Ok(atomos_cryptography::random::public_array::<16>()?)
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use atomos_image::sector;
    use atomos_output::Output;
    use atomos_syscall_process::replacement::{Existing, Name, moved};

    use super::{Asked, asked, command, one_db_certificate, read_back, written};
    use crate::command_line::arguments::Medium;
    use crate::install::finished::tests::a_build;
    use crate::testing::enrolling::tests::{a_db_key, a_system, an_image};

    /// The project `office` in `at`: the laptop and the desk, installed, and
    /// the runner, a virtual machine -- no machine a medium carries.
    fn office(at: &Path) {
        std::fs::write(
            at.join("atomos.project.yaml"),
            "name: office\nproprietary: false\nretention:\n  security_evidence: 90d\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\n    people: 4\nmachines:\n  \
             - name: laptop\n    instances: one\n  - name: desk\n    instances: one\n  - name: \
             runner\n    instances: one\n\
             organisation: Example Studio\ntitle: The office's machines\nlanguage: en\n",
        )
        .expect("a project");
        // A machine installed is its disks: a pool on one, each.
        let pool = "file_cache: 50%\npools:\n  - name: data\n    disks: 1\n    \
                    datasets:\n      - name: srv\n        path: /srv\n";
        for (machine, target) in [
            ("laptop", format!("target: installation\n{pool}")),
            ("desk", format!("target: installation\n{pool}")),
            ("runner", "target: vm\n".to_owned()),
        ] {
            std::fs::write(
                at.join(format!("{machine}.atomos.yaml")),
                format!(
                    "{target}keyboard: us\nlocale: C.UTF-8\nsleep: \
                     allowed\nusers:\n  - name: ada\n    service: false\n    shell: /bin/bash\n"
                ),
            )
            .expect("a machine");
        }
        for machine in ["laptop", "desk"] {
            std::fs::write(
                at.join(format!("{machine}.settings.yaml")),
                settled(machine),
            )
            .expect("its settings");
        }
    }

    /// The settings the office gives `machine`: its name, and its pool on
    /// the one disk of its serial.
    fn settled(machine: &str) -> String {
        format!(
            "hostname: {machine}\npools:\n  - pool: data\n    disks: [{}-1]\n",
            machine.to_uppercase()
        )
    }

    /// The settings of the office in `at` as `--settings` gives them: the
    /// laptop's and the desk's, each in its file.
    fn settings(at: &Path) -> Vec<String> {
        ["laptop", "desk"]
            .map(|machine| {
                format!(
                    "{machine}={}",
                    at.join(format!("{machine}.settings.yaml")).display()
                )
            })
            .to_vec()
    }

    /// The finished build of `machine` in `images`, its UKI `uki`.
    fn built(images: &Path, machine: &str, uki: &[u8]) {
        built_with(images, machine, (uki, b"MZ, systemd-boot"));
    }

    /// [`built`], its boot loader `loader`.
    fn built_with(images: &Path, machine: &str, (uki, loader): (&[u8], &[u8])) {
        let (system, verity) = a_system();
        a_build(
            images,
            (machine, machine),
            (uki, [&system, &verity, loader]),
            crate::slot::tests::RECORDED,
        );
    }

    /// `atomos installer write` of the office in `at` into `destination`,
    /// its builds in `at`, of the sectors `files` says, under `--yes`.
    fn written_into(
        at: &Path,
        destination: &Path,
        files: Option<sector::Size>,
        keys: Option<PathBuf>,
    ) -> Result<(), anyhow::Error> {
        command(
            &Medium::Write {
                destination: destination.to_owned(),
                config: Some(at.join("laptop.atomos.yaml")),
                images: Some(at.to_owned()),
                keys,
                settings: settings(at),
                cache: None,
                sector_size: files,
            },
            (true, None),
            &Output::new(false),
        )
    }

    /// The office in `at`, each machine it installs built, no db
    /// certificate named.
    fn an_office_built(at: &Path) -> Vec<u8> {
        office(at);
        std::fs::create_dir_all(at.join("keys")).expect("made");
        let uki = an_image();
        built(at, "laptop", &uki);
        built(at, "desk", &uki);
        uki
    }

    /// A version as signed for a machine's stick, and its approval.
    fn stick_signed() -> crate::publish::stick::Signed {
        crate::publish::stick::Signed {
            manifest: b"atomos-update\nproject office\n".to_vec(),
            expires: atomos_vault::administrator::Day::today(),
            approval: Some((
                atomos_update::source::Request::Approval {
                    statement: [0xab; 32],
                }
                .file(),
                b"atomos-brake-approval\n".to_vec(),
            )),
        }
    }

    /// Verifies: REQ-UPDATE-160. Technique: partition. Oracle: reference.
    #[test]
    fn the_key_is_opened_once_for_every_machine_that_takes_updates_and_never_for_the_others() {
        // The stick carries the version each machine's writer takes, signed
        // by the key the administrator publishes with, opened -- its
        // passphrase asked -- once for the command (Q-471, CLI-030); a
        // machine that takes no updates is signed none and asks nothing.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        an_office_built(at);
        let super::Delivered::Medium(_, office) =
            super::delivered(Some(&at.join("atomos.project.yaml"))).expect("the office")
        else {
            panic!("the office's medium");
        };
        let project = crate::publish::tests::Project::new();
        let image = project.built("20240101t0000z", "13.1", 1);
        let resolution = crate::reading::resolution(&project.file()).expect("the project");
        let gw = super::Installed {
            place: project.place(),
            name: "gw".to_owned(),
            config: resolution.machine("gw").expect("assembled").config.clone(),
        };
        let images = image.parent().expect("its directory");
        // The office's laptop and desk take no updates: never opened.
        let openings = std::cell::Cell::new(0);
        let mut counted = || -> Result<_, anyhow::Error> {
            openings.set(openings.get() + 1);
            Ok(Some(project.key.clone()))
        };
        let (output, _) = Output::kept(false);
        let none = super::signed_versions(&office, at, &mut counted, &output).expect("none");
        assert_eq!(none, [None, None]);
        assert_eq!(openings.get(), 0);
        // A machine that takes none between two that take updates -- the
        // gateway, carried twice as a medium carries two of its kind: the
        // key opened once for both.
        let machines: Vec<super::Installed> = std::iter::once(gw.clone())
            .chain(office.first().cloned())
            .chain(std::iter::once(gw))
            .collect();
        let signed =
            super::signed_versions(&machines, images, &mut counted, &output).expect("signed");
        assert_eq!(openings.get(), 1);
        assert!(signed[1].is_none());
        let verifier = atomos_update::verifier::Ed25519 {
            administrators: &project.administrators,
        };
        for one in [&signed[0], &signed[2]] {
            let whose = atomos_update::written::verified_then_read(
                &one.as_ref().expect("gw takes updates").manifest,
                &verifier,
                atomos_vault::administrator::Day::today(),
                |vouched| {
                    atomos_update::manifest::read(vouched).map(|read| read.signer().name.clone())
                },
            )
            .expect("the writer's verifier takes it");
            assert_eq!(whose, "nick");
        }
        // Kept in the machine's own store, where `atomos publish` and
        // `atomos approve` find it.
        assert!(
            project
                .place()
                .keys()
                .join(crate::publish::store::DIRECTORY)
                .join(crate::publish::store::MANIFEST)
                .is_file()
        );
        // No key: nothing signed, the stick installs, and that is said once.
        let (output, kept) = Output::kept(false);
        let mut keyless = || -> Result<_, anyhow::Error> {
            openings.set(openings.get() + 1);
            Ok(None)
        };
        let unsigned =
            super::signed_versions(&machines, images, &mut keyless, &output).expect("installs");
        assert_eq!(unsigned, [None, None, None]);
        assert_eq!(openings.get(), 2);
        assert_eq!(
            kept.status().matches(super::NO_KEY).count(),
            1,
            "{}",
            kept.status()
        );
    }

    /// `result`'s error, said with its causes.
    fn refused(result: Result<(), anyhow::Error>) -> String {
        atomos_error::said(result.expect_err("refused").as_ref())
    }

    /// That the medium's ESP `esp` holds the laptop's version signed for
    /// its stick and its approval beside its UKI, and the desk's manifest
    /// alone: no approval where none is wanted.
    fn versions_laid(esp: &atomos_image::read::Esp) {
        let signed = stick_signed();
        let approval = signed.approval.as_ref().expect("an approval");
        for (file, bytes) in [
            (atomos_update::source::MANIFEST, signed.manifest.as_slice()),
            (approval.0.as_str(), approval.1.as_slice()),
        ] {
            let at = atomos_image::installer::signed("laptop", file);
            let laid = esp
                .files
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(&at))
                .map(|(_, bytes)| bytes.as_slice());
            assert_eq!(laid, Some(bytes), "{at}, beside the laptop's UKI");
        }
        let desk: Vec<String> = esp
            .files
            .iter()
            .map(|(name, _)| name.to_ascii_lowercase())
            .filter(|name| {
                name.starts_with("efi/atomos/desk/")
                    && (name.contains("manifest") || name.contains("approval"))
            })
            .collect();
        assert_eq!(
            desk,
            ["efi/atomos/desk/manifest"],
            "the desk's manifest beside its UKI, and no approval where none is wanted"
        );
    }

    #[test]
    fn a_build_s_files_replaced_after_they_were_verified_are_never_written() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let uki = an_office_built(at);
        let (system, _) = a_system();
        let output = Output::new(false);
        let medium = at.join("medium.img");
        let keys = at.join("keys");
        // The office read -- every build verified and opened -- then
        // `replaced`, then the medium laid out and written.
        let replaced_then_written = |replaced: &dyn Fn()| -> Result<(), anyhow::Error> {
            let super::Delivered::Medium(project, machines) =
                super::delivered(Some(&at.join("atomos.project.yaml")))?
            else {
                panic!("the office's medium");
            };
            let onto = super::Onto::opened(&medium, None)?;
            let mut read = machines
                .iter()
                .map(|machine| {
                    super::read_of(
                        (machine, settled(&machine.name)),
                        (at, Some(&keys)),
                        (&onto, &medium),
                        &output,
                    )
                })
                .collect::<Result<Vec<_>, anyhow::Error>>()?;
            // The laptop's version as signed for its stick, and its
            // approval: laid beside its UKI.
            read[0].signed = Some(stick_signed());
            // The desk's, wanting no approval: its manifest alone.
            read[1].signed = Some(crate::publish::stick::Signed {
                approval: None,
                ..stick_signed()
            });
            replaced();
            super::laid_out_and_written(
                &project,
                &read,
                (onto, &medium),
                (None, (true, None)),
                &output,
            )
        };
        // Other files put at every name of the laptop's build: what was
        // verified is written.
        replaced_then_written(&|| {
            for ending in ["efi", "loader.efi", "root.raw", "root-verity.raw"] {
                let other = at.join("other");
                std::fs::write(&other, b"MZ, another file").expect("written");
                // Over it: the file verified keeps no name.
                moved(
                    Name::path(&other),
                    Name::path(&at.join(format!("laptop.{ending}"))),
                    Existing::Replaced,
                )
                .expect("put in its place");
            }
        })
        .expect("written as verified");
        let esp = atomos_image::read::esp(&medium).expect("its ESP");
        let carried = atomos_image::installer::boot_image("laptop", crate::slot::tests::RECORDED.0);
        let on = esp
            .files
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(&carried))
            .map(|(_, bytes)| bytes.as_slice());
        assert_eq!(on, Some(uki.as_slice()), "the UKI that was verified");
        versions_laid(&esp);
        let opened = std::fs::File::open(&medium).expect("opened");
        let mut front = vec![0; 34 * 512];
        std::os::unix::fs::FileExt::read_exact_at(&opened, &mut front, 0).expect("read");
        let first = atomos_image::gpt::read(&front, sector::Size::Bytes512)
            .expect("a table")
            .held()[1]
            .extent
            .first();
        let mut held = vec![0; system.len()];
        std::os::unix::fs::FileExt::read_exact_at(&opened, &mut held, first * 512).expect("read");
        assert_eq!(held, system, "the system that was verified");
        // The desk's system written to after it was verified: refused, and
        // said.
        built(at, "laptop", &uki);
        let said = refused(replaced_then_written(&|| {
            let mut changed = system.clone();
            changed[0] ^= 1;
            std::fs::write(at.join("desk.root.raw"), &changed).expect("written over");
        }));
        assert!(
            said.contains("desk.root.raw changed after it was held to its record"),
            "{said}"
        );
    }

    #[test]
    fn each_machine_a_medium_carries_is_given_its_settings_once_held_to_it_before_anything() {
        // Requirement: atomos Setup, started from the medium for a machine,
        // installs it onto the disks its settings name (M8.29, decision 0133
        // as amended 2026-12-26): every machine the medium carries is given
        // its settings, held to its configuration as Setup holds them where
        // that needs no disk, before anything is opened (§6b). Technique:
        // partition of `--settings`' values -- well formed or not, a machine
        // carried or not, once or twice, every machine named or one not,
        // settings that read or not, that fit their machine or not -- and a
        // virtual machine's disk, which carries none. Oracle: the refusal's
        // words, and nothing written.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        an_office_built(at);
        let medium = at.join("medium.img");
        let with = |config: &str, given: Vec<String>| {
            refused(command(
                &Medium::Write {
                    destination: medium.clone(),
                    config: Some(at.join(config)),
                    images: Some(at.to_owned()),
                    keys: Some(at.join("keys")),
                    settings: given,
                    cache: None,
                    sector_size: None,
                },
                (true, None),
                &Output::new(false),
            ))
        };
        let [laptop, desk] = [0, 1].map(|one| settings(at)[one].clone());
        let runner = format!("runner={}", at.join("laptop.settings.yaml").display());
        for (given, says) in [
            (
                vec![laptop.clone(), "desk".to_owned()],
                "--settings \"desk\": it is <machine>=<file>",
            ),
            (
                vec![laptop.clone(), "=desk.yaml".to_owned()],
                "--settings \"=desk.yaml\": it is <machine>=<file>",
            ),
            (
                vec![laptop.clone(), "desk=".to_owned()],
                "--settings \"desk=\": it is <machine>=<file>",
            ),
            (
                vec![laptop.clone(), desk.clone(), runner.clone()],
                "--settings names runner, which is no machine this medium carries -- it carries \
                 laptop, desk --",
            ),
            (
                vec![laptop.clone(), laptop.clone(), desk.clone()],
                "--settings names laptop twice",
            ),
            (vec![laptop.clone()], "desk is given no settings"),
            (Vec::new(), "laptop is given no settings"),
        ] {
            let said = with("atomos.project.yaml", given);
            assert!(
                said.contains(says) && said.contains("nothing has been written"),
                "{said}"
            );
            assert!(!medium.exists(), "nothing written: {said}");
        }
        // Settings that do not read: said as the machine's.
        let missing = format!("desk={}", at.join("missing.yaml").display());
        let said = with("atomos.project.yaml", vec![laptop.clone(), missing]);
        assert!(
            said.starts_with(
                "the settings of desk, which the medium carries -- nothing has \
                 been written"
            ) && said.contains("missing.yaml"),
            "{said}"
        );
        assert!(!medium.exists(), "nothing written: {said}");
        // Settings that do not fit their machine: a single machine's that
        // do not name it, refused as Setup would refuse them.
        std::fs::write(at.join("desk.settings.yaml"), "layout: none-yet\n").expect("written");
        let said = with("atomos.project.yaml", vec![laptop.clone(), desk.clone()]);
        assert!(
            said.starts_with("the settings of desk, which the medium carries")
                && said.contains("hostname is not written, and this is a single machine's"),
            "{said}"
        );
        assert!(!medium.exists(), "nothing written: {said}");
        // Settings that put the machine on no disk, or on a pool it does
        // not declare: refused as Setup would refuse them on the machine.
        for (text, says) in [
            ("hostname: desk\n", "the settings put no pool on a disk"),
            (
                "hostname: desk\npools:\n  - pool: cache\n    disks: [DESK-1]\n",
                "the configuration declares no pool called cache",
            ),
        ] {
            std::fs::write(at.join("desk.settings.yaml"), text).expect("written");
            let said = with("atomos.project.yaml", vec![laptop.clone(), desk.clone()]);
            assert!(
                said.starts_with("the settings of desk, which the medium carries")
                    && said.contains(says),
                "{said}"
            );
            assert!(!medium.exists(), "nothing written: {said}");
        }
        // A virtual machine's disk carries none: its build binds them.
        let said = with("runner.atomos.yaml", vec![runner]);
        assert!(
            said.contains("runner is a virtual machine, whose disk carries no settings"),
            "{said}"
        );
        assert!(!medium.exists(), "nothing written: {said}");
    }

    #[test]
    fn a_medium_carries_every_machine_the_project_installs_in_the_sectors_it_stands_for() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let uki = an_image();
        an_office_built(at);
        for (files, sector) in [
            (None, sector::Size::Bytes512),
            (Some(sector::Size::Bytes512), sector::Size::Bytes512),
            (Some(sector::Size::Bytes4096), sector::Size::Bytes4096),
        ] {
            let medium = at.join(format!("medium-{}.img", sector.bytes()));
            written_into(at, &medium, files, Some(at.join("keys"))).expect("a medium");
            assert_eq!(
                atomos_image::read::sector(&medium).expect("a table"),
                sector
            );
            let esp = atomos_image::read::esp(&medium).expect("an ESP");
            assert_eq!(
                esp.sector, sector,
                "the ESP's FAT counts in the disk's sectors"
            );
            let names: Vec<&str> = esp.files.iter().map(|(name, _)| name.as_str()).collect();
            for machine in ["laptop", "desk"] {
                assert!(
                    names.contains(&format!("loader/entries/{machine}.conf").as_str()),
                    "{names:?}"
                );
                let carried = esp
                    .files
                    .iter()
                    .find(|(name, _)| *name == atomos_image::installer::settings(machine))
                    .map(|(_, contents)| contents.as_slice());
                assert_eq!(
                    carried,
                    Some(settled(machine).as_bytes()),
                    "{machine}'s settings, beside its UKI"
                );
            }
            assert!(
                !names.iter().any(|name| name.contains("runner")),
                "a virtual machine is no machine a medium carries: {names:?}"
            );
            // A file is as large as the medium: the ESP and two systems.
            let (system, verity) = a_system();
            let mebibytes = |bytes: usize| (bytes as u64).next_multiple_of(1 << 20);
            assert_eq!(
                std::fs::metadata(&medium).expect("there").len(),
                (1 << 20)
                    + atomos_image::disk::ESP
                    + 2 * (mebibytes(system.len()) + mebibytes(verity.len()))
                    + (1 << 20),
                "{} sectors",
                sector.bytes()
            );
            // Its systems where the table places them, from their files.
            let opened = std::fs::File::open(&medium).expect("opened");
            let read = |at: u64, length: usize| {
                let mut bytes = vec![0; length];
                std::os::unix::fs::FileExt::read_exact_at(&opened, &mut bytes, at).expect("read");
                bytes
            };
            let one = sector.bytes();
            let front = read(0, usize::try_from(one * 34).expect("small"));
            let found = atomos_image::gpt::read(&front, sector).expect("a table");
            let held = found.held();
            for (number, bytes) in [(1, &system), (2, &verity), (3, &system), (4, &verity)] {
                assert_eq!(
                    &read(held[number].extent.first() * one, bytes.len()),
                    bytes,
                    "partition {number} in {sector} sectors"
                );
            }
            reads_back((&opened, &medium), &uki, (&system, &verity));
        }
    }

    /// The medium at `medium`, opened as `opened`, read back as laptop's --
    /// `uki`, its system and its verity -- and refused as another UKI's,
    /// other settings' and another loader's.
    fn reads_back(
        (opened, medium): (&std::fs::File, &Path),
        uki: &[u8],
        (system, verity): (&[u8], &[u8]),
    ) {
        let settings = settled("laptop");
        let carried = atomos_image::installer::Carried {
            machine: "laptop",
            uki,
            version: crate::slot::tests::RECORDED.0,
            loader: b"MZ, systemd-boot",
            settings: settings.as_bytes(),
            image: system.len() as u64,
            verity: verity.len() as u64,
            signed: &[],
        };
        read_back(opened, medium, &[carried]).expect("it starts the build");
        let other = atomos_image::installer::Carried {
            uki: b"another UKI",
            ..carried
        };
        let said = atomos_error::said(
            read_back(opened, medium, &[other])
                .expect_err("not what was built")
                .as_ref(),
        );
        assert!(
            said.contains("does not start what was built of laptop"),
            "{said}"
        );
        let unsettled = atomos_image::installer::Carried {
            settings: b"hostname: another\n",
            ..carried
        };
        let said = atomos_error::said(
            read_back(opened, medium, &[unsettled])
                .expect_err("other settings")
                .as_ref(),
        );
        assert!(said.contains("settings other than its own"), "{said}");
        let loader = atomos_image::installer::Carried {
            loader: b"another loader",
            ..carried
        };
        let said = atomos_error::said(
            read_back(opened, medium, &[loader])
                .expect_err("another loader")
                .as_ref(),
        );
        assert!(said.contains("does not start systemd-boot"), "{said}");
    }

    #[test]
    fn a_medium_that_does_not_read_back_is_said_so() {
        // What is no medium, and what has no end to look for its table at.
        let directory = tempfile::tempdir().expect("a directory");
        let none = directory.path().join("zeroes.img");
        std::fs::write(&none, vec![0; 1 << 20]).expect("written");
        let carried = atomos_image::installer::Carried {
            machine: "laptop",
            uki: b"a UKI",
            version: crate::slot::tests::RECORDED.0,
            loader: b"MZ, systemd-boot",
            settings: b"hostname: laptop\n",
            image: 1,
            verity: 1,
            signed: &[],
        };
        let said = refused(read_back(
            &std::fs::File::open(&none).expect("opened"),
            &none,
            &[carried],
        ));
        assert!(
            said.contains(&format!("reading {} back", none.display())),
            "{said}"
        );
        let (pipe, _other_end) = std::io::pipe().expect("a pipe");
        let said = refused(read_back(
            &std::fs::File::from(std::os::fd::OwnedFd::from(pipe)),
            Path::new("a pipe"),
            &[carried],
        ));
        assert!(said.contains("reading a pipe back"), "{said}");
    }

    #[test]
    fn writing_over_a_device_is_asked_before_a_build_is_read_and_again_before_it_is_written() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path().join("sdx");
        let device = super::Named {
            path: &at,
            name: "sdx",
            said: "a test's, 1 MiB, removable",
        };
        let output = Output::new(false);
        let on = (Some(device), at.as_path());
        // Under --yes by its name, before a build is read, and not again.
        asked(on, Asked::BeforeReading, (true, Some("sdx")), &output).expect("its name");
        asked(on, Asked::BeforeWriting, (true, Some("sdx")), &output).expect("asked before");
        let said = refused(asked(
            on,
            Asked::BeforeReading,
            (true, Some("sdy")),
            &output,
        ));
        assert!(said.contains("--yes=sdy names another disk"), "{said}");
        let said = refused(asked(on, Asked::BeforeReading, (true, None), &output));
        assert!(said.contains("is confirmed by its name"), "{said}");
        // Nobody there: refused before a build is read, and never taken for
        // a yes once it is laid out. A person at a terminal is not asked.
        if !atomos_tui::attended() {
            let said = refused(asked(on, Asked::BeforeReading, (false, None), &output));
            assert!(
                said.contains(&format!("writing over {}", at.display())),
                "{said}"
            );
            let said = refused(asked(on, Asked::BeforeWriting, (false, None), &output));
            assert!(said.contains("will be overwritten"), "{said}");
        }
        // A file: never asked, and a name given for one refused at once.
        let file = (None, at.as_path());
        asked(file, Asked::BeforeReading, (false, None), &output).expect("a file");
        asked(file, Asked::BeforeWriting, (true, Some("sdx")), &output).expect("said before");
        let said = refused(asked(
            file,
            Asked::BeforeReading,
            (true, Some("sdx")),
            &output,
        ));
        assert!(
            said.contains("--yes=sdx names a device to write over, and"),
            "{said}"
        );
    }

    #[test]
    fn a_file_there_is_written_over_through_what_was_opened_and_emptied_first() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        an_office_built(at);
        let medium = at.join("medium.img");
        // Larger than the medium, and not noughts: nothing of it is left.
        std::fs::write(&medium, b"before").expect("written");
        std::fs::File::options()
            .write(true)
            .open(&medium)
            .expect("opened")
            .set_len(40 << 30)
            .expect("large");
        written_into(at, &medium, None, Some(at.join("keys"))).expect("a medium");
        let length = std::fs::metadata(&medium).expect("there").len();
        assert!(length < 40 << 30, "{length} bytes: emptied first");
        let head = std::fs::read(&medium)
            .map(|bytes| bytes[..6].to_vec())
            .expect("read");
        assert_ne!(head, b"before");
    }

    #[test]
    fn a_link_a_name_under_dev_that_is_no_device_and_what_is_neither_are_never_written() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        an_office_built(at);
        let keys = Some(at.join("keys"));
        // A link, though it leads to a file: refused, said where it leads,
        // and what it leads to as it was.
        let theirs = at.join("theirs.img");
        std::fs::write(&theirs, b"theirs").expect("written");
        let link = at.join("link.img");
        std::os::unix::fs::symlink(&theirs, &link).expect("a link");
        let said = refused(written_into(at, &link, None, keys.clone()));
        assert!(
            said.contains(&format!(
                "{} is a link to {}, and a disk is written by its own name",
                link.display(),
                theirs.display()
            )),
            "{said}"
        );
        assert_eq!(std::fs::read(&theirs).expect("there"), b"theirs");
        // A name under /dev the kernel made no disk of: never a file there,
        // in memory, standing in the way of the node it makes later.
        let missing = PathBuf::from(format!("/dev/atomos-test-{}", std::process::id()));
        let said = refused(written_into(at, &missing, None, keys.clone()));
        assert!(
            said.contains("is not there, and a disk under /dev is one the kernel made"),
            "{said}"
        );
        assert!(!missing.exists(), "nothing made at {}", missing.display());
        // A file under /dev -- in /dev/shm, which is memory -- is no disk.
        let shm = tempfile::tempdir_in("/dev/shm").expect("a directory in memory");
        let file = shm.path().join("medium.img");
        std::fs::write(&file, b"not a disk").expect("written");
        let said = refused(written_into(at, &file, None, keys.clone()));
        assert!(said.contains("is a file under /dev"), "{said}");
        assert_eq!(std::fs::read(&file).expect("there"), b"not a disk");
        // A directory is neither; a name under a file cannot be looked at.
        let said = refused(written_into(at, at, None, keys.clone()));
        assert!(said.contains("is neither a disk nor a file"), "{said}");
        let said = refused(written_into(at, &theirs.join("under"), None, keys));
        assert!(said.starts_with("cannot look at "), "{said}");
    }

    #[test]
    fn a_machine_whose_vault_opens_at_boot_is_on_no_medium_until_setup_makes_its_key() {
        // Only atomos Setup makes the device's own key the vault opens with
        // as it installs the machine -- sealed to the TPM, or wrapped under
        // the image's key a passphrase gives (decision 0258,
        // D-20261224-0120) -- and not yet (M8.30): a medium carrying it is
        // refused before anything is read or written, whichever way the
        // vault opens -- as a virtual machine's disk is, without exception
        // (virtual_disk.rs's own test).
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        office(at);
        let pools = "pools:\n  - name: data\n    disks: 1\n    encrypted: true\n    \
                     datasets:\n      - name: srv\n        path: /srv\n";
        let written = |config: &str, destination: &Path| {
            refused(command(
                &Medium::Write {
                    destination: destination.to_owned(),
                    config: Some(at.join(config)),
                    images: None,
                    keys: None,
                    settings: Vec::new(),
                    cache: None,
                    sector_size: None,
                },
                (true, None),
                &Output::new(false),
            ))
        };
        for way in ["tpm", "passphrase"] {
            std::fs::write(
                at.join("desk.atomos.yaml"),
                format!("target: installation\nvault:\n  unlock: {way}\n{pools}"),
            )
            .expect("a machine");
            atomos_config::recommended::write(at).expect("its choices written");
            let medium = at.join("medium.img");
            let said = written("atomos.project.yaml", &medium);
            assert!(
                said.contains("desk's vault opens at boot with the device's own key")
                    && said.contains("05-setupbundle")
                    && said.contains("06-setupseals"),
                "{way}: {said}"
            );
            assert!(!medium.exists(), "nothing written");
        }
    }

    #[test]
    fn a_medium_is_a_project_s_of_a_machine_it_installs_and_one_boot_loader_s() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let medium = at.join("medium.img");
        // An image built already, which is no project's machine.
        std::fs::write(at.join("built.efi"), an_image()).expect("an image");
        let said = refused(command(
            &Medium::Write {
                destination: medium.clone(),
                config: Some(at.join("built.efi")),
                images: None,
                keys: None,
                settings: Vec::new(),
                cache: None,
                sector_size: None,
            },
            (true, None),
            &Output::new(false),
        ));
        assert!(
            said.contains("is no machine of a project: an installer medium is a project's"),
            "{said}"
        );
        // A project of virtual machines alone: nothing a medium carries, and
        // each one's disk written by naming it.
        std::fs::write(
            at.join("atomos.project.yaml"),
            "name: lab\nproprietary: false\nretention:\n  security_evidence: 90d\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\n    people: 4\nmachines:\n  - \
             name: runner\n    instances: one\n  - name: builder\n    instances: one\n\
             organisation: Example Studio\ntitle: The office's machines\nlanguage: en\n",
        )
        .expect("a project");
        for machine in ["runner", "builder"] {
            std::fs::write(
                at.join(format!("{machine}.atomos.yaml")),
                "target: vm\nkeyboard: us\nlocale: C.UTF-8\nsleep: allowed\nusers:\n  - name: ada\n    service: false\n    shell: /bin/bash\n",
            )
            .expect("a machine");
        }
        let said = refused(command(
            &Medium::Write {
                destination: medium.clone(),
                config: Some(at.join("atomos.project.yaml")),
                images: None,
                keys: None,
                settings: Vec::new(),
                cache: None,
                sector_size: None,
            },
            (true, None),
            &Output::new(false),
        ));
        assert!(
            said.contains("installs no machine from a medium")
                && said.contains("`atomos installer write <machine>.img <machine>`"),
            "{said}"
        );
        assert!(!medium.exists(), "nothing written");
        // Machines signed by two db keys: no one boot loader starts both.
        let other = tempfile::tempdir().expect("a directory");
        let at = other.path();
        office(at);
        for machine in ["laptop", "desk"] {
            let keys = at.join("atomos.project.keys").join(machine);
            std::fs::create_dir_all(&keys).expect("made");
            a_db_key(&keys);
            let signer = atomos_engine::secure_boot::Signer::new(
                &std::fs::read_to_string(keys.join("secure-boot-db.key")).expect("the key"),
                &std::fs::read_to_string(keys.join("secure-boot-db.crt")).expect("its certificate"),
            )
            .expect("a signer");
            let uki = signer.sign(an_image()).expect("signed");
            built_with(at, machine, (&uki, &uki));
        }
        let said = refused(written_into(at, &medium, None, None));
        assert!(
            said.contains(
                "laptop and desk are signed by different Secure Boot db keys, and a medium starts \
                 one boot loader"
            ),
            "{said}"
        );
        assert!(!medium.exists(), "nothing written");
        one_db_certificate(&[]).expect("no machine, and no two keys");
    }

    #[test]
    fn writing_over_a_device_is_confirmed_by_its_name_and_by_no_other() {
        let at = Path::new("/dev/sdx");
        let device = super::Named {
            path: at,
            name: "sdx",
            said: "a test's, 1 MiB, removable",
        };
        let output = Output::new(false);
        super::confirmed(device, (true, Some("sdx")), &output, &atomos_tui::confirm)
            .expect("its name");
        let other = refused(super::confirmed(
            device,
            (true, Some("sdy")),
            &output,
            &atomos_tui::confirm,
        ));
        assert!(
            other.starts_with(
                "--yes=sdy names another disk than /dev/sdx, which is sdx (a test's, 1 MiB, \
                 removable)"
            ),
            "{other}"
        );
        let none = refused(super::confirmed(
            device,
            (true, None),
            &output,
            &atomos_tui::confirm,
        ));
        assert!(
            none.contains("is confirmed by its name, under --yes as well: --yes=sdx"),
            "{none}"
        );
        // Asked of a person, where there is one; never answered for one.
        if !atomos_tui::attended() {
            let unattended = refused(super::confirmed(
                device,
                (false, None),
                &output,
                &atomos_tui::confirm,
            ));
            assert!(unattended.contains("-- sdx: a test's"), "{unattended}");
        }
        // Asked, the name typed in full alone confirms it: another word, an
        // empty line and the end of input are no, and nothing is written.
        for (typed, confirms) in [
            ("sdx\n", true),
            ("no\n", false),
            ("\n", false),
            ("", false),
            ("sdy\n", false),
        ] {
            let (reader, mut writer) = std::io::pipe().expect("a pipe");
            std::io::Write::write_all(&mut writer, typed.as_bytes()).expect("typed");
            drop(writer);
            let ask = |question: &str, word: &str| {
                atomos_tui::confirm_from(question, word, std::os::fd::AsFd::as_fd(&reader))
            };
            let said = super::confirmed(device, (false, None), &output, &ask);
            if confirms {
                said.expect("confirmed by its name");
            } else {
                let no = refused(said);
                assert_eq!(
                    no, "not confirmed, and nothing has been written to /dev/sdx",
                    "{typed:?}"
                );
            }
        }
    }

    #[test]
    fn a_device_is_never_written_over_with_nobody_there_to_confirm_it() {
        // Refused before a build is read (§6b): only where nobody is there,
        // which a run of the tests is unless a person started it at a
        // terminal -- who is never asked here -- and only as root, who alone
        // opens a device to find it one.
        let Some(device) = std::fs::read_dir("/sys/block")
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| Path::new("/dev").join(entry.file_name()))
            .find(|path| path.exists())
            .filter(|_| !atomos_tui::attended())
        else {
            return;
        };
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        office(at);
        let said = refused(command(
            &Medium::Write {
                destination: device.clone(),
                config: Some(at.join("laptop.atomos.yaml")),
                images: Some(at.to_owned()),
                keys: None,
                settings: settings(at),
                cache: None,
                sector_size: None,
            },
            (false, None),
            &Output::new(false),
        ));
        assert!(
            said.contains(&format!("writing over {}", device.display()))
                || said.contains("needs root"),
            "{said}"
        );
    }

    #[test]
    fn a_name_for_yes_is_a_device_s_and_dev_is_dev_however_it_is_reached() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        an_office_built(at);
        let medium = at.join("medium.img");
        let said = refused(command(
            &Medium::Write {
                destination: medium.clone(),
                config: Some(at.join("laptop.atomos.yaml")),
                images: Some(at.to_owned()),
                keys: Some(at.join("keys")),
                settings: settings(at),
                cache: None,
                sector_size: None,
            },
            (true, Some("sdc")),
            &Output::new(false),
        ));
        assert!(
            said.contains("--yes=sdc names a device to write over, and")
                && said.contains("is a file"),
            "{said}"
        );
        assert!(!medium.exists(), "nothing written");
        // /dev through a link to it: the filesystem the kernel names its
        // disks on, a name the kernel made nothing of refused there too.
        let link = at.join("devices");
        std::os::unix::fs::symlink("/dev", &link).expect("a link");
        let missing = link.join(format!("atomos-test-{}", std::process::id()));
        let said = refused(written_into(at, &missing, None, Some(at.join("keys"))));
        assert!(
            said.contains("is not there, and a disk under /dev is one the kernel made"),
            "{said}"
        );
        assert!(!missing.exists(), "nothing made under /dev");
    }

    #[test]
    fn a_medium_is_never_written_into_a_file_named_for_another_format() {
        // Decision 0141: a medium is a raw disk -- a `.qcow2` holding one is
        // read as no qcow2.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        an_office_built(at);
        for ending in ["qcow2", "vmdk", "vhd", "vhdx", "vdi", "QCOW2"] {
            let file = at.join(format!("medium.{ending}"));
            let said = refused(written_into(at, &file, None, Some(at.join("keys"))));
            assert!(
                said.contains("a medium is a raw disk")
                    && said.contains(".img or .raw")
                    && said.contains("nothing has been written"),
                "{said}"
            );
            assert!(!file.exists(), "{ending}");
        }
        // A raw disk's endings, and a name of no format's, are written.
        for name in ["medium.img", "medium.raw", "medium"] {
            written_into(at, &at.join(name), None, Some(at.join("keys"))).expect(name);
        }
    }

    #[test]
    fn a_medium_that_cannot_be_written_says_where() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        an_office_built(at);
        let nowhere = at.join("gone/medium.img");
        let said = refused(written_into(at, &nowhere, None, Some(at.join("keys"))));
        assert!(
            said.contains(&format!("cannot write {}", nowhere.display())),
            "{said}"
        );
    }

    #[test]
    fn a_medium_is_never_written_over_a_build_it_is_written_from() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        an_office_built(at);
        for file in ["laptop.efi", "desk.root.raw", "laptop.manifest.json"] {
            let before = std::fs::read(at.join(file)).expect("there");
            let said = refused(written_into(
                at,
                &at.join(file),
                None,
                Some(at.join("keys")),
            ));
            assert!(said.contains("of a build it is written from"), "{said}");
            assert_eq!(
                std::fs::read(at.join(file)).expect("there"),
                before,
                "{file} as it was"
            );
        }
    }

    #[test]
    fn a_medium_written_says_its_machines_its_sectors_and_how_it_starts() {
        let one = |machine| atomos_image::installer::Carried {
            machine,
            uki: b"MZ",
            version: "20261220t0900z",
            loader: b"MZ",
            settings: b"hostname: laptop\n",
            image: 4096,
            verity: 4096,
            signed: &[],
        };
        let carried = [one("gw"), one("desk")];
        let summary = |onto, sector, device| {
            written(
                "/office/atomos.project.yaml",
                &carried,
                (onto, sector, 20 << 30, device),
                std::time::Duration::ZERO,
            )
        };
        let mut expected = atomos_output::Summary::new("Installer medium written");
        expected.row(["Project", "/office/atomos.project.yaml"]);
        expected.row(["Machines", "gw 20261220t0900z, desk 20261220t0900z"]);
        expected.row([
            "Written to",
            "/dev/sdb (sdb: SanDisk, 28.7 GiB, serial 4C53, removable)",
        ]);
        expected.row([
            "Laid out in",
            "4096-byte sectors, as the disk it is on answers",
        ]);
        expected.row(["Took", &atomos_output::duration(std::time::Duration::ZERO)]);
        expected.row([
            "Starts",
            "systemd-boot's menu of the machines, each starting atomos Setup, which installs it \
             onto the disks its settings name -- the one chosen, gw highlighted, and none \
             where none is: the menu waits; flushed, it may be removed now",
        ]);
        assert_eq!(
            summary(
                "/dev/sdb (sdb: SanDisk, 28.7 GiB, serial 4C53, removable)",
                sector::Size::Bytes4096,
                true
            ),
            expected
        );
        // A file is laid out for a disk of exactly its size, which is said.
        let mut expected = atomos_output::Summary::new("Installer medium written");
        expected.row(["Project", "/office/atomos.project.yaml"]);
        expected.row(["Machines", "gw 20261220t0900z, desk 20261220t0900z"]);
        expected.row(["Written to", "medium.img"]);
        expected.row(["Laid out in", "512-byte sectors, as said of the file"]);
        expected.row(["Took", &atomos_output::duration(std::time::Duration::ZERO)]);
        expected.row([
            "Starts".to_owned(),
            format!(
                "systemd-boot's menu of the machines, each starting atomos Setup, which installs \
                 it onto the disks its settings name -- the one chosen, gw highlighted, and \
                 none where none is: the menu waits, from a disk of exactly {} -- the table's \
                 backup at its end: write a stick or a disk by naming its device, which the \
                 medium is laid out for",
                atomos_output::size(20 << 30)
            ),
        ]);
        assert_eq!(
            summary("medium.img", sector::Size::Bytes512, false),
            expected
        );
    }
}
