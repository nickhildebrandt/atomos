// SPDX-License-Identifier: Apache-2.0

//! The one installation, behind every front end that installs onto disks
//! -- `atomos install` and atomos Setup's install program (roadmap M8.29,
//! M8.18; the setupinstall review, finding 1): every hold an installation
//! makes, in one order, before anything is written, and then the writing.
//!
//! 1. An image whose vault opens at boot refused, as long as Setup does not
//!    make the device's own key there (decision 0258, D-20261224-0120,
//!    roadmap M8.30); the settings, read and
//!    held to who names the machine and to the
//!    socket rule, as the image declares both ([`crate::declared`]): a
//!    class's machine's settings name no machine, a single machine's name
//!    it, and a socket with no network untagged carries the image's PPPoE
//!    sessions alone (Q-121).
//! 2. Each disk they name: as the front end names it, or found by its
//!    serial, waited for where udev has not recorded it yet
//!    ([`crate::attached`]); whose the disks are ([`Destination`]).
//! 3. The machine's hardware held to what the image needs (decision 0099):
//!    what its configuration asks closed over the UKI installed, raised to
//!    the floor the image carries, by the one rule the build records it by
//!    ([`atomos_hardware::asked::Asked::needs`]) -- refused below the
//!    minimum, and below the recommended level where the configuration
//!    acknowledges nothing (decision 0154); where the disks are another
//!    machine's, said to be held by nothing here. The version needs no
//!    proof beside it: it is inside the signed image (decision 0078 as
//!    amended).
//! 4. Every disk laid out and held to what it must hold, then confirmed by
//!    the front end, as each says it ([`FrontEnd::confirmed`]) --
//!    `atomos install` asks the operator, Setup names each disk it writes
//!    over and what it holds, and refuses one of another machine's
//!    installation -- then written, read back, and the boot entries
//!    written last ([`crate::install`]).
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
//! hook of theirs does ([`FrontEnd`]). Stopped by its service's stop, an
//! installation ends at once, as a power cut would, and says how far it
//! came ([`stop`]).

pub mod stop;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use atomos_hardware::cpuid::Processor;
use atomos_hardware::judged::Acknowledged;
use atomos_hardware::requirements::{Level, Requirements};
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

/// What is installed: what its image declares, what it needs of a
/// machine's hardware, its UKI -- with where it was read -- and the system
/// for slot A of every disk of the boot set.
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
/// build recorded it or as the image declares it: its requirements, what
/// its configuration acknowledges of what the hardware raises, and what the
/// hardware's rules judge the machine by -- what the configuration says,
/// and whether the image is what runs where the installation runs, which
/// the front end knows (decision 0099 as amended 2026-12-24).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Needs {
    /// The two levels.
    pub requirements: Requirements,
    /// The dimensions acknowledged below the recommended level, and the
    /// rules whose findings are acknowledged.
    pub acknowledged: Acknowledged,
    /// What the configuration says the hardware's rules judge the machine
    /// by.
    pub configuration: atomos_hardware::fitness::Configuration,
    /// Whether the image is what runs where the installation runs: where it
    /// is, the drivers of the system that runs are its own (M8.46).
    pub running: atomos_hardware::fitness::Running,
}

impl Needs {
    /// What the image that declares `declared` needs, its UKI `uki` and the
    /// floor its own tree carries `floor`
    /// ([`atomos_hardware::requirements::FLOOR_IN_IMAGE`]): what its
    /// configuration asks closed over the UKI by the one rule the build
    /// records it by ([`atomos_hardware::asked::Asked::needs`]) -- the
    /// hardware's rules judging by what it declares of its configuration
    /// and by whether it runs where it is installed from, `running`, which
    /// the front end says.
    #[must_use]
    pub fn declared(
        declared: &Declared,
        floor: &Level,
        uki: &[u8],
        running: atomos_hardware::fitness::Running,
    ) -> Self {
        Self {
            requirements: declared.hardware.needs(floor, uki.len() as u64),
            acknowledged: declared.acknowledged.clone(),
            configuration: declared.configuration.clone(),
            running,
        }
    }
}

/// The settings of the machine installed: where they were read, and their
/// text, which the ESP of every disk of the boot set carries.
#[derive(Debug, Clone, Copy)]
pub struct Settings<'a> {
    /// Where they were read.
    pub at: &'a Path,
    /// What they say.
    pub text: &'a str,
}

/// The machine the installation runs on, as it is read: its root -- its
/// hardware, its disks and udev's links to them -- what its processor
/// can do, where its firmware's variables would be and its mount table.
#[derive(Debug, Clone)]
pub struct Here<'a> {
    /// The root it is read under.
    pub root: &'a Path,
    /// What its processor answers of itself, as CPUID says.
    pub processor: Processor,
    /// Where the kernel's command line it started with is read, `None`
    /// where nothing hands it: [`atomos_hardware::vulnerability::COMMAND_LINE`]
    /// where the whole of `/proc` is seen, or the copy atomos Setup's unit
    /// is handed, whose `ProcSubset=pid` hides it
    /// ([`atomos_hardware::vulnerability::COMMAND_LINE_HANDED`]).
    pub command_line: Option<&'a Path>,
    /// Its firmware's variables, where efivarfs would have them.
    pub efivars: atomos_uefi_variables::Variables,
    /// Its mount table.
    pub mounts: &'a Path,
}

/// What the front end says of the disks: each it names itself, by its
/// serial; the sectors a file stands for; whether the disks are for
/// another machine, whatever they are; and who reads its confirmation,
/// which a disk no serial identifies is said in
/// ([`crate::serial::identified`]).
#[derive(Debug, Clone, Copy)]
pub struct Disks<'a> {
    /// The disks named, by their serials.
    pub named: &'a BTreeMap<String, PathBuf>,
    /// The sectors a file stands for: 512 where none is said.
    pub files: Option<atomos_boot_disk::sector::Size>,
    /// Whether the front end says they are another machine's.
    pub another: bool,
    /// Who reads the confirmation.
    pub reader: crate::serial::Reader,
    /// The certificates of the keys the project signs its UKIs with, which
    /// tell this project's installations on the disks
    /// ([`crate::contents::Holds::of_this`]): none where none can be read,
    /// and then no disk holds this machine's installation.
    pub signers: Option<&'a atomos_image::signed_data::Vouching>,
}

/// What a front end does at each of its moments of an installation.
///
/// How it confirms is every front end's own to say: [`FrontEnd::confirmed`]
/// has no default (roadmap M8.50), so that no front end installs without
/// saying how. Both ask the one erasure's questions
/// ([`crate::erasure::confirmed`]): blank disks go on, and each disk that
/// holds anything is written over only once its word is typed out --
/// `atomos install` at the terminal, or `--yes` in advance; atomos Setup at
/// the console, within its bound. A front end that says nothing of it is
/// refused by the compiler:
///
/// ```compile_fail
/// use std::path::PathBuf;
///
/// use atomos_installer::Error;
/// use atomos_installer::installation::FrontEnd;
///
/// struct Silent;
///
/// impl FrontEnd for Silent {
///     fn staging(&mut self) -> Result<(PathBuf, &'static str), Error> {
///         Ok((PathBuf::from("/run/staged"), "a directory of its own"))
///     }
/// }
/// ```
///
/// and the same front end saying it, here by nothing, compiles:
///
/// ```
/// use std::path::PathBuf;
///
/// use atomos_installer::Error;
/// use atomos_installer::installation::FrontEnd;
///
/// struct Silent;
///
/// impl FrontEnd for Silent {
///     fn confirmed(
///         &mut self,
///         _: &str,
///         _: &[atomos_installer::install::Target],
///     ) -> Result<(), Error> {
///         Ok(())
///     }
///
///     fn staging(&mut self) -> Result<(PathBuf, &'static str), Error> {
///         Ok((PathBuf::from("/run/staged"), "a directory of its own"))
///     }
/// }
/// ```
pub trait FrontEnd {
    /// What sees the kernel or udev report a block device under `root`,
    /// for a disk not attached yet ([`attached::Udev`]).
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
    /// machine `machine` installed onto `targets`, each with what it is and
    /// what it holds -- confirmed as the front end confirms, which it has to
    /// say.
    ///
    /// # Errors
    ///
    /// What stops it, nothing written.
    fn confirmed(&mut self, machine: &str, targets: &[Target]) -> Result<(), Error>;

    /// Where each disk is laid out before it is written.
    ///
    /// # Errors
    ///
    /// No such place.
    fn staging(&mut self) -> Result<(PathBuf, &'static str), Error>;
}

/// The disks of an installation, admitted ([`admitted`]): the settings read
/// and held to the image, with their text, which every boot disk's ESP carries;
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

/// Refused where the vault of the machine `name` opens at boot (`keyed`) --
/// by its TPM, or by a passphrase typed or handed over by the hypervisor:
/// it opens with the device's own key (D-20261224-0120), which atomos Setup
/// makes there as it installs the machine -- sealed to the TPM, or wrapped
/// under the image's key -- and does not make yet: the image's key reaches
/// Setup only in the installation bundle (05-setupbundle, roadmap M8.14),
/// and Setup seals or wraps the device's key only once 06-setupseals builds
/// it (roadmap M8.30). Installed now, the machine would find no key of its
/// own at its first start, and the image's key, which every device of the
/// image shares, is put on no device in its place (the coordinator's
/// ruling of 2026-12-27 on devicekeypassphrase). The one check every
/// installer asks, a virtual machine's disk too, without exception
/// (archreview-r91). The first hold of an installation ([`admitted`]),
/// which every front end asks before anything else as well: Setup before it reads the system it started, `atomos install` and
/// an installation medium before they build.
///
/// # Errors
///
/// A vault that opens at boot, said with why and what ends it.
pub fn not_keyed_yet(name: &str, keyed: bool) -> Result<(), Error> {
    if keyed {
        return Err(Error::new(format!(
            "{name}'s vault opens at boot with the device's own key (D-20261224-0120), which \
             atomos Setup makes there as it installs the machine (decision 0258) and does not \
             make yet: the image's key reaches Setup only in the installation bundle \
             (05-setupbundle), and Setup seals or wraps the device's key only once 06-setupseals \
             builds it (roadmap M8.30). Installed now, {name} would find no key of its own at its \
             first start and open its vault at no start, and the image's key, which every device \
             of the image shares, is put on no device in its place, so nothing has been written \
             (`unbuilt-tpm-staging`)"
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
/// An image whose vault opens at boot, whose device's key nothing makes
/// yet; settings
/// that do not read or do not fit the image, a disk not found or one the
/// admission refuses, or what the front end refuses: nothing written.
pub fn admitted(
    declared: &Declared,
    settings: Settings<'_>,
    (here, disks): (&Here<'_>, Disks<'_>),
    front: &mut dyn FrontEnd,
    output: &Output,
) -> Result<Admitted, Error> {
    not_keyed_yet(&declared.machine, declared.keyed)?;
    let read = settings_read(settings, declared)?;
    let machine = read
        .hostname
        .clone()
        .unwrap_or_else(|| declared.machine.clone());
    let (by_id, devices) = (
        here.root.join(crate::serial::BY_ID.trim_start_matches('/')),
        here.root.join(install::DEVICES.trim_start_matches('/')),
    );
    let sources = crate::serial::Sources {
        by_id: &by_id,
        devices: &devices,
    };
    let located = located(
        (settings, &read),
        (here, &sources, disks.named),
        front,
        output,
    )?;
    let (targets, admitted) = install::targets(
        &read,
        &located,
        disks.files,
        (&sources, disks.reader, disks.signers),
    )?;
    let places = under(here.root);
    let whose = install::destination(
        disks.another,
        targets.iter().map(|target| {
            (
                target.device,
                install::external(&places, (target.device, target.numbers), &devices),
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
/// can be: a machine that does not carry the image, a disk too small, what
/// the front end refuses -- or what went wrong writing.
pub fn installed(
    image: &Image<'_>,
    admitted: Admitted,
    here: &Here<'_>,
    front: &mut dyn FrontEnd,
    output: &Output,
) -> Result<Installed, Error> {
    let declared = image.declared;
    let Admitted {
        settings,
        text,
        machine,
        targets,
        disks,
        whose,
    } = admitted;
    hardware_held((image, &settings.sockets_named()), &whose, here, output)?;
    let places = under(here.root);
    let devices = here.root.join(install::DEVICES.trim_start_matches('/'));
    let id = install::machine_id()?;
    let listed = install::listed(declared, (&targets, &places, &devices), &machine)?;
    let beside = install::beside(&id, text.as_bytes(), &listed);
    let layouts = install::laid_out(
        declared,
        (image.uki.1, &beside),
        Some(image.system),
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
        &Firmware::read(&here.efivars, here.mounts),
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
/// path of [`atomos_pool_members::Places::this`] under it.
fn under(root: &Path) -> atomos_pool_members::Places {
    let this = atomos_pool_members::Places::this();
    let at = |path: &Path| root.join(path.strip_prefix("/").unwrap_or(path));
    atomos_pool_members::Places {
        block: at(&this.block),
        dev: at(&this.dev),
        members: at(&this.members),
        esp: at(&this.esp),
    }
}

/// The settings `settings` read, by the one reader every settings file is
/// read with -- `atomos install`, `atomos installer write`, atomos Setup,
/// `atomos build --settings` and `atomos validate --settings` alike: read
/// and checked, held to who names the machine where `naming` says it, and
/// each disk named by a serial as udev spells one
/// ([`atomos_hardware::serial::is_spelled`]); a refusal said where it is,
/// file, line and column (§6).
///
/// # Errors
///
/// Settings that do not read, naming where, or a disk named by what udev
/// spells no serial as.
pub fn settings_parsed(
    settings: Settings<'_>,
    naming: Option<atomos_settings::Naming>,
) -> Result<atomos_settings::Settings, Error> {
    let read = match naming {
        Some(naming) => atomos_settings::Settings::read_for(settings.text, naming),
        None => atomos_settings::Settings::read(settings.text),
    }
    .map_err(|refused| {
        let at = match refused.position {
            Some((line, column)) => format!("{}:{line}:{column}", settings.at.display()),
            None => settings.at.display().to_string(),
        };
        Error::because(at, refused.error)
    })?;
    // A disk is named by its serial as udev spells it -- the one string the
    // machine's hardware record, atomos Setup and udev's links show -- and
    // never by what no serial is spelled as: a disk that shows none, which
    // the record names by its kernel's name in brackets.
    if let Some(disk) = read
        .disks()
        .into_iter()
        .find(|disk| !atomos_hardware::serial::is_spelled(disk.serial))
    {
        let of = disk.role.said(|&(pool, _)| pool);
        return Err(Error::new(format!(
            "{}: the disk {:?}{of} is named by no serial as udev spells one{} -- a disk is \
             named by its serial as the machine's hardware record, atomos Setup and udev's \
             links in /dev/disk/by-id show it, and one that shows no serial by none",
            settings.at.display(),
            disk.serial,
            spellings(disk.serial)
        )));
    }
    Ok(read)
}

/// How udev spells `disk`, a text no serial is spelled as, on each way into
/// a disk's link ([`atomos_hardware::serial::Rule`]): each spelling with
/// the disks it is written for, after a colon -- nothing where udev writes
/// it as no serial on any.
fn spellings(disk: &str) -> String {
    use atomos_hardware::serial::{Rule, spelled};
    let mut spellings: Vec<(String, Vec<Rule>)> = Vec::new();
    for rule in Rule::ALL {
        let Some(written) = spelled(disk.as_bytes(), rule) else {
            continue;
        };
        match spellings.iter_mut().find(|(there, _)| *there == written) {
            Some((_, rules)) => rules.push(rule),
            None => spellings.push((written, vec![rule])),
        }
    }
    if spellings.is_empty() {
        return String::new();
    }
    // One spelling on every way in, said once; else each with its buses,
    // whose names hold no "and" of their own.
    if let [(written, rules)] = spellings.as_slice()
        && rules.len() == Rule::ALL.len()
    {
        return format!(": udev spells it {written:?} on every bus");
    }
    let said: Vec<String> = spellings
        .iter()
        .map(|(written, rules)| {
            let disks: Vec<String> = rules.iter().map(ToString::to_string).collect();
            let disks = match disks.split_last() {
                Some((last, [])) => last.clone(),
                Some((last, before)) => format!("{} and {last}", before.join(", ")),
                None => String::new(),
            };
            format!("{written:?} on {disks}")
        })
        .collect();
    format!(": udev spells it {}", said.join("; "))
}

/// The settings `settings` read ([`settings_parsed`]), held to who names
/// the machine, to the socket rule, to the boot set and to the pools the
/// image declares, as `declared` says each ([`crate::install::boot_given`],
/// [`crate::install::pools_given`]): the first hold
/// of [`admitted`], and the one `atomos installer write` holds each
/// machine's settings to before a medium carries them for Setup --
/// whatever Setup holds them to that needs no disk.
///
/// # Errors
///
/// Settings that do not read or do not fit the image, naming where, or
/// whose disks do not make the boot set and the pools it declares.
pub fn settings_read(
    settings: Settings<'_>,
    declared: &Declared,
) -> Result<atomos_settings::Settings, Error> {
    let read = settings_parsed(settings, Some(declared.naming))?;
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
    crate::install::boot_given(declared, read.boot.len())?;
    crate::install::pools_given(declared, &given)?;
    Ok(read)
}

/// Each disk the settings `written` name, as `settings` read them, by its
/// serial: where `named` puts it, or where `sources` find it attached
/// under `here`'s root, waited for until the kernel or udev reports it
/// ([`attached::found`]) -- the front end told before the first wait: what
/// [`admitted`] finds first.
///
/// # Errors
///
/// What [`attached::found`] refuses, or the front end.
pub fn located(
    (written, settings): (Settings<'_>, &atomos_settings::Settings),
    (here, sources, named): (
        &Here<'_>,
        &crate::serial::Sources<'_>,
        &BTreeMap<String, PathBuf>,
    ),
    front: &mut dyn FrontEnd,
    output: &Output,
) -> Result<BTreeMap<String, PathBuf>, Error> {
    let serials: Vec<&str> = settings
        .disks()
        .into_iter()
        .map(|disk| disk.serial)
        .filter(|serial| !named.contains_key(*serial))
        .collect();
    let mut located = named.clone();
    if !serials.is_empty() {
        // Each hook of the front end's in its turn: none is asked while
        // the other is lent.
        let front = std::cell::RefCell::new(front);
        located.extend(attached::found(
            (sources, &crate::device::holding),
            &attached::Wanted {
                settings: written,
                serials: &serials,
                named,
            },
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
/// ([`Needs`]), where the disks are its own (`whose`), by the one hold
/// ([`atomos_hardware::judged::held`]) whichever front end installs: each
/// shortfall and finding the configuration acknowledges is said, what could
/// not be read warned of, and what could not be judged said once,
/// neutrally; where the disks are another machine's, that nothing here
/// holds its hardware, and what does. The devices are judged by what the
/// drivers of the system that runs make of them ([`atomos_hardware::devices`]),
/// and a socket the settings name, `named`, whose Ethernet controller the
/// image has no driver for is short of the minimum where the image runs:
/// the network bound to it cannot come up (M8.46,
/// [`atomos_hardware::judged::Judgement::with_named_sockets`]).
///
/// # Errors
///
/// Hardware that does not read, a machine that does not carry the image,
/// or an acknowledgement this machine is known not to answer: nothing
/// written.
pub fn hardware_held(
    (image, named): (&Image<'_>, &[String]),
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
    let inventory =
        atomos_hardware::inventory::Inventory::of(here.root, here.command_line, &here.processor)
            .said(
                "reading this machine's hardware, which the image is held to before anything is \
         written: nothing has been written",
            )?;
    let drivers = atomos_hardware::devices::read(here.root);
    let judged_for = atomos_hardware::fitness::Image {
        configuration: &image.needs.configuration,
        running: image.needs.running,
        drivers: &drivers,
    };
    let judgement =
        atomos_hardware::judged::judged(&image.needs.requirements, Some(&judged_for), &inventory)
            .with_named_sockets(named, &judged_for);
    let acknowledged =
        atomos_hardware::judged::held(&judgement, &inventory, &image.needs.acknowledged)
            .said("this machine does not carry the image, and nothing has been written")?;
    // Said by its finding's identifier, as a note: the catalogue's entries
    // are the configuration's (`atomos_catalogue`), which nothing on the
    // machine's side reaches.
    for shortfall in &acknowledged.shortfalls {
        output.note(&format!(
            "{shortfall}, which the configuration acknowledges ({})",
            shortfall.dimension.finding()
        ));
    }
    for finding in &acknowledged.findings {
        output.note(&format!(
            "{}, which the configuration acknowledges ({})",
            finding.said(),
            finding.rule().id()
        ));
    }
    // What could not be read is warned of (decision 0308, detect and
    // warn); what was not reported, or is a virtual machine's host's, is
    // said once, neutrally.
    for unread in judgement
        .not_judged
        .iter()
        .filter(|unknown| unknown.unread())
    {
        output.alert(&format!("this machine's hardware: {unread}"));
    }
    if let Some(unknown) = atomos_hardware::judged::not_judged(&judgement.not_judged) {
        output.note(&unknown);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
