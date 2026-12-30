// SPDX-License-Identifier: Apache-2.0

//! `atomos-setup`: atomos Setup's install program (roadmap M8.29), which
//! its service runs once `atomos-setup.target` is reached (decision 0260).
//! It installs the image the machine started from onto the disks the
//! settings on its ESP name -- an installed disk's, or, on the project's
//! installer medium, the settings of the machine whose entry started it
//! ([`started::Origin`]), the choice of that entry in the medium's menu the
//! consent (decision 0133 as amended 2026-12-27). Before anything is
//! written it names each disk it writes over and what the disk holds, and
//! refuses a disk that holds the atomos installation of another machine
//! than the one chosen (roadmap M8.50, [`Setup::confirmed`]): the UKI and the system as
//! `atomos-init` found them ([`started`]), what the image declares
//! (`atomos_installer::declared`), and the installer's one installation
//! (`atomos_installer::installation`) -- the settings held to the image,
//! the disks found by their serials and waited for until udev records them,
//! the machine's hardware held to what the image needs and to the floor
//! the image holds its machine to, every disk held to what it must hold
//! before any is written, written by the one writer and read back,
//! the machine's ID, its settings and its members' list on every ESP, and
//! last a boot entry for each disk first in this machine's boot order.
//! While it waits for a disk, its own entry is the machine's next start
//! ([`one_shot`]). What it does goes to its standard error, the summary to
//! its standard output, both on the console as well; what stops it is
//! said, and it ends 1 -- among it a boot entry not written, as the
//! firmware would start the medium again. Its service starts the machine
//! again where it ends 0. Stopped -- a halt, a restart, its time limit --
//! it ends at once, as a power cut would, and says how far it came
//! ([`at_its_stop`], `atomos_installer::installation::stop`).

#![forbid(unsafe_code)]

mod one_shot;
mod started;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use atomos_installer::declared;
use atomos_installer::install::{Destination, Target, Unwritten};
use atomos_installer::installation::stop::{AtItsStop, Stop};
use atomos_installer::installation::{self, Disks, FrontEnd, Here, Image, Settings};
use atomos_output::Output;

/// Where `atomos-init` mounted the ESP the machine started from, which
/// holds the UKI that started it, its boot loader and its settings.
const ESP: &str = atomos_init::esp::RUNNING_AT;

/// The directory of `/run` the service hands the program as its own
/// (`RuntimeDirectory=atomos-setup`), where the writer lays each disk out
/// before it writes it: in the memory Setup runs in, as `/run` is.
const STAGED: &str = "/run/atomos-setup";

/// What a person at the machine can do once Setup has stopped short of
/// installing it, the last line it says: nothing in Setup answers the
/// power button -- no logind runs there (decision 0260: no login on a
/// console) -- and the machine is started again only from what Setup
/// installed, so the firmware's own power-off is the one step left, which
/// every machine's power button takes when it is held (ACPI's power button
/// override, four seconds).
const WAY_OUT: &str =
    "Nothing more happens here: hold the power button until the machine turns off.";

/// What stops an installation.
#[derive(Debug, thiserror::Error)]
enum Error {
    /// A file it reads that does not read.
    #[error("{what}")]
    Read {
        /// What was read, and why.
        what: String,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
    /// What the image declares, refused.
    #[error(transparent)]
    Declared(#[from] declared::Unread),
    /// What the machine started from, not found as `atomos-init` left it.
    #[error(transparent)]
    Started(#[from] started::Error),
    /// The floor the image holds its machine to, not read from the image.
    #[error("reading the floor the image holds its machine to")]
    Floor(#[source] atomos_update::machine::Error),
    /// The installation.
    #[error(transparent)]
    Installer(#[from] atomos_installer::Error),
    /// Its stop, which it could not make one it hears.
    #[error(transparent)]
    Unheard(#[from] atomos_installer::installation::stop::Unheard),
    /// Installed, and no boot entry written: the firmware would start the
    /// medium again.
    #[error(
        "every disk is installed, and no boot entry was written -- {0}: the machine is not \
         started again, as its firmware would start what it started before; choose the disk in \
         its boot menu"
    )]
    NotFirst(Unwritten),
    /// Installed, its boot entry first, and the mark the machine is started
    /// again on not written.
    #[error(
        "every disk is installed and its boot entry is first, and {path} could not be written: \
         the machine is not started again; start it again yourself"
    )]
    Unmarked {
        /// The mark.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
}

fn main() {
    // systemd's stop blocked first of all, while the program is its one
    // thread, so that every thread it makes blocks it too.
    let stop = Stop::blocked();
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&arguments, env!("CARGO_BIN_NAME")) {
        std::process::exit(i32::from(status));
    }
    let output = Output::new(false);
    if !arguments.is_empty() {
        output.error(
            "atomos-setup takes no arguments: what it installs is what the machine started, onto \
             the disks the settings on its ESP name -- nothing has been written",
        );
        std::process::exit(2);
    }
    let said = AtItsStop::new(at_its_stop(Reached::Reading));
    let install = {
        let (output, said) = (output.clone(), said.clone());
        move || {
            let installed = installed(
                Path::new("/"),
                (
                    &BTreeMap::new(),
                    atomos_hardware::cpuid::Processor::detected(),
                ),
                (&output, &said),
            )
            .map_err(|error| output.error(&stopped(&error)));
            i32::from(installed.is_err())
        }
    };
    // The installation on a thread of its own, this one waiting for the
    // stop: returns only where the stop cannot be heard, before anything is
    // written.
    let Err(unheard) = stop.and_then(|stop| stop.heard_while(&said, &output, install));
    output.error(&stopped(&Error::from(unheard)));
    std::process::exit(1);
}

/// How far Setup came, as a stop finds it.
#[derive(Debug, Clone, Copy)]
enum Reached<'a> {
    /// Nothing written: what it reads, holds and names.
    Reading,
    /// Waiting for a disk not attached yet, its own entry the machine's
    /// next start ([`one_shot`]).
    Waiting,
    /// Writing over the disks named, from its first write on.
    Writing(&'a [String]),
    /// Every disk written and read back, and the boot entries written where
    /// they were: the machine not started again yet.
    Installed,
}

/// What Setup says as a stop ends it, having come as far as `reached`:
/// before its first write, that nothing was written; while it writes, that
/// it ended as a power cut ends it, the lines before saying how far each
/// disk came, and what its next start does with a disk half written -- what
/// it does with every disk, which it reads by the partition table at its
/// front, the first thing the writer writes, and installs again where it is
/// no other machine's ([`atomos_installer::contents::Holds::of_another`]).
fn at_its_stop(reached: Reached<'_>) -> String {
    match reached {
        Reached::Reading => "atomos Setup was stopped before it wrote anything: no disk has \
                             been written"
            .to_owned(),
        Reached::Waiting => "atomos Setup was stopped while it waited for its disks, before it \
                             wrote anything: no disk has been written, and the machine's next \
                             start is atomos Setup again"
            .to_owned(),
        Reached::Writing(disks) => format!(
            "atomos Setup was stopped while it wrote over {}: it ended at once, as a power cut \
             would, and the lines before say how far it came -- the machine is not taken as \
             installed and not started again; started into atomos Setup again, it reads each \
             disk by the partition table at its front, which is written first, and installs it \
             again: one the writing had not reached as it found it before, one it had as this \
             machine's own",
            disks.join(" and ")
        ),
        Reached::Installed => "atomos Setup was stopped once every disk was installed and read \
                               back, before the machine was started again: started again, it \
                               starts from its disks where their boot entry was written first"
            .to_owned(),
    }
}

/// What Setup says as it stops short of installing the machine: why, and
/// on its last line the way out ([`WAY_OUT`]).
fn stopped(error: &Error) -> String {
    format!("{}\n{WAY_OUT}", atomos_error::said(error))
}

/// atomos Setup as the installation's front end: the disks laid out in the
/// memory it runs in, each disk it writes over named before anything is
/// written and one of another machine's installation refused
/// ([`Setup::confirmed`]), and its own entry the machine's next start while
/// it waits for a disk ([`one_shot`]).
struct Setup<'o> {
    /// The firmware's variables.
    efivars: PathBuf,
    /// The entry systemd-boot started.
    entry: String,
    /// The next start, while Setup holds it.
    armed: Option<one_shot::Armed>,
    /// Where it says what it does.
    output: &'o Output,
    /// What it says where a stop ends it, kept up to date as it goes.
    said: AtItsStop,
    /// Each disk it writes over, named, once confirmed.
    disks: Vec<String>,
}

impl<'o> Setup<'o> {
    /// Setup on the machine whose firmware's variables are at `efivars`,
    /// started as `entry`, saying what it does on `output` and, where a
    /// stop ends it, how far it came in `said`.
    fn new(efivars: PathBuf, entry: String, (output, said): (&'o Output, &AtItsStop)) -> Self {
        Self {
            efivars,
            entry,
            armed: None,
            output,
            said: said.clone(),
            disks: Vec::new(),
        }
    }
}

/// A disk the settings name that holds the atomos installation of another
/// machine than the one Setup installs -- its partition table written for
/// another machine, whatever its settings name: refused, nothing written
/// (roadmap M8.50) -- the catalogue's `disk-of-another-machine`.
#[derive(Debug, thiserror::Error)]
#[error(
    "{path} ({said}), the disk {serial} of the pool {pool}, {holds}, whose partition table \
     atomos wrote for another machine than {machine}: atomos Setup never writes over another \
     machine's installation, and nothing has been written -- name {machine}'s own disks in its \
     settings (`{finding}`)",
    finding = atomos_hardware::DISK_OF_ANOTHER_MACHINE
)]
struct OfAnotherMachine {
    /// Where the disk was found.
    path: String,
    /// What it is, as the one description says it.
    said: String,
    /// The serial the settings name it by.
    serial: String,
    /// The pool it would be a member of.
    pool: String,
    /// What it holds, as a person reads it: the installation of the
    /// machine its settings name, or one that names none.
    holds: String,
    /// The machine Setup installs.
    machine: String,
}

/// What holding the next start refused, as the installation stops on it.
fn front_end(error: one_shot::Error) -> atomos_installer::Error {
    atomos_installer::Error::FrontEnd(Box::new(error))
}

impl FrontEnd for Setup<'_> {
    fn waiting(&mut self, _missing: &[&str]) -> Result<(), atomos_installer::Error> {
        self.armed = one_shot::Armed::of(&self.efivars, &self.entry).map_err(front_end)?;
        if self.armed.is_some() {
            self.said.now(at_its_stop(Reached::Waiting));
        }
        Ok(())
    }

    fn found(
        &mut self,
        _settings: &atomos_settings::Settings,
        _whose: &Destination,
    ) -> Result<(), atomos_installer::Error> {
        self.said.now(at_its_stop(Reached::Reading));
        self.armed
            .take()
            .map_or(Ok(()), one_shot::Armed::spent)
            .map_err(front_end)
    }

    /// The machine chosen in the medium's menu is the consent (decision
    /// 0133 as amended 2026-12-27); before anything is written, a disk
    /// that holds the atomos installation of another machine than
    /// `machine` -- its table written for another, whatever its settings
    /// name ([`atomos_installer::contents::Holds::of_another`]) -- is
    /// refused, nothing written and no disk said to be written over; else
    /// each disk written over is named -- what it is, by the one
    /// description, and what it holds. The machine's own disk is installed
    /// again.
    fn confirmed(
        &mut self,
        machine: &str,
        targets: &[Target],
    ) -> Result<(), atomos_installer::Error> {
        if let Some(target) = targets
            .iter()
            .find(|target| target.holds.of_another(machine, &target.serial))
        {
            return Err(atomos_installer::Error::FrontEnd(Box::new(
                OfAnotherMachine {
                    path: target.path.display().to_string(),
                    said: target.said.clone(),
                    serial: target.serial.clone(),
                    pool: target.pool.clone(),
                    holds: target.holds.to_string(),
                    machine: machine.to_owned(),
                },
            )));
        }
        for target in targets {
            self.output.note(&format!(
                "atomos Setup writes over {} ({}), the disk {} of the pool {}, which {}",
                target.path.display(),
                target.said,
                target.serial,
                target.pool,
                target.holds
            ));
        }
        self.disks = targets
            .iter()
            .map(|target| format!("{} (the disk {})", target.path.display(), target.serial))
            .collect();
        Ok(())
    }

    /// Asked last before the first write: from here on, a stop finds it
    /// writing.
    fn staging(&mut self) -> Result<(PathBuf, &'static str), atomos_installer::Error> {
        self.said.now(at_its_stop(Reached::Writing(&self.disks)));
        Ok((PathBuf::from(STAGED), "the memory atomos Setup runs in"))
    }
}

/// The image the machine under `root` started installed onto the disks the
/// settings on its ESP name, said on `output`, and how far it came kept in
/// `said` for a stop ([`at_its_stop`]): each found by its serial
/// among the disks attached, or where `named` puts it -- nowhere, in the
/// program, which nobody names a disk to; a file, in a test of it -- the
/// machine's processor as `processor` says.
///
/// # Errors
///
/// What [`Error`] says: before anything is written where it can be.
fn installed(
    root: &Path,
    (named, processor): (
        &BTreeMap<String, PathBuf>,
        atomos_hardware::cpuid::Processor,
    ),
    (output, said): (&Output, &AtItsStop),
) -> Result<(), Error> {
    written(
        root,
        &Read::under(root)?,
        (named, processor),
        (output, said),
    )
}

/// What Setup reads of the machine under `root` before it writes anything:
/// what the image declares, the firmware's variables, the settings on the
/// ESP and where they are, and what the machine started from -- the UKI
/// among it read once, its bytes admitted ([`started::Started::read`]).
struct Read {
    /// What the image declares its installation is held to and lays out.
    declared: declared::Declared,
    /// The firmware's variables.
    efivars: PathBuf,
    /// Where the settings are on the ESP.
    settings_at: PathBuf,
    /// The settings.
    settings: String,
    /// What the machine started from.
    started: started::Started,
}

impl Read {
    /// What Setup reads of the machine under `root`.
    ///
    /// # Errors
    ///
    /// What does not read, or is refused, as [`Error`] says: nothing has
    /// been written.
    fn under(root: &Path) -> Result<Self, Error> {
        let esp = root.join(ESP.trim_start_matches('/'));
        let declared = declared::read(&read(
            &root.join(declared::FILE.trim_start_matches('/')),
            "what the image declares its installation is held to and lays out",
        )?)?;
        installation::not_keyed_yet(&declared.machine, declared.keyed)?;
        let efivars = root.join(atomos_init::esp::EFIVARS.trim_start_matches('/'));
        let (origin, entry) = started::Origin::read(&efivars, &declared.machine)?;
        let settings_at = origin.settings(&esp);
        let settings = read(
            &settings_at,
            "the settings on the ESP the machine started from, which name the disks to install",
        )?;
        let started = started::Started::read(root, (&esp, &efivars), (&origin, entry))?;
        Ok(Self {
            declared,
            efivars,
            settings_at,
            settings,
            started,
        })
    }
}

/// The image the machine under `root` started, as Setup `read` it, installed
/// as [`installed`] says: what is written is the UKI's bytes it read and
/// admitted, never the ESP's file read again, which may hold others by now
/// (roadmap M8.51).
///
/// # Errors
///
/// What [`Error`] says.
fn written(
    root: &Path,
    read: &Read,
    (named, processor): (
        &BTreeMap<String, PathBuf>,
        atomos_hardware::cpuid::Processor,
    ),
    (output, said): (&Output, &AtItsStop),
) -> Result<(), Error> {
    let Read {
        declared,
        efivars,
        settings_at,
        settings,
        started,
    } = read;
    let system = started.system();
    // The floor the image carries in its own tree, read as its updater
    // reads it.
    let floor = atomos_update::machine::Machine::under(root)
        .hardware_floor()
        .map_err(Error::Floor)?;
    // What Setup installs is the image the machine started: the one that
    // runs here, whose microcode the processor took at this start.
    let needs = installation::Needs::declared(
        declared,
        &floor.minimum,
        started.uki().1,
        atomos_hardware::fitness::Running::TheImage,
    );
    let mounts = root.join(atomos_mounts::MOUNTINFO.trim_start_matches('/'));
    // The kernel's command line, which the unit's ProcSubset=pid hides
    // from it, as its manager hands it.
    let command_line = atomos_hardware::vulnerability::command_line_handed(
        atomos_secret::credential::directory().as_deref(),
    );
    let here = Here {
        root,
        processor,
        command_line: command_line.as_deref(),
        efivars,
        mounts: &mounts,
    };
    let mut front = Setup::new(efivars.clone(), started.entry().to_owned(), (output, said));
    let admitted = installation::admitted(
        declared,
        Settings {
            at: settings_at,
            text: settings,
        },
        (
            &here,
            Disks {
                named,
                files: None,
                another: false,
                reader: atomos_installer::serial::Reader::Nobody,
            },
        ),
        &mut front,
        output,
    )?;
    let installed = installation::installed(
        &Image {
            declared,
            needs: &needs,
            uki: started.uki(),
            system,
        },
        admitted,
        &here,
        &mut front,
        output,
    )?;
    said.now(at_its_stop(Reached::Installed));
    output.summary(&installed.summary());
    restarted(root, installed.entries)
}

/// Whether the machine under `root` is started again once its disks are
/// installed (`atomos-setup-restart.service`, after a success alone, on
/// [`installation::INSTALLED`]): only where a boot entry for its disks was
/// written first in its boot order, as the firmware then starts what was
/// installed -- marked so, for the unit's condition. With none, whatever
/// the reason, it would start what it started before -- the medium -- so
/// Setup fails, saying why, and marks nothing.
fn restarted(
    root: &Path,
    entries: Result<Vec<atomos_installer::install::Written>, atomos_installer::install::Unwritten>,
) -> Result<(), Error> {
    entries.map_err(Error::NotFirst)?;
    let mark = root.join(installation::INSTALLED.trim_start_matches('/'));
    mark.parent()
        .map_or(Ok(()), std::fs::create_dir_all)
        .and_then(|()| std::fs::write(&mark, "installed\n"))
        .map_err(|source| Error::Unmarked { path: mark, source })
}

/// The text at `path`, `what` it is.
fn read(path: &Path, what: &str) -> Result<String, Error> {
    std::fs::read_to_string(path).map_err(|source| Error::Read {
        what: format!("reading {}, {what}", path.display()),
        source,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;

    use proptest::strategy::Strategy as _;

    use super::{AtItsStop, ESP, Error, STAGED, installed};

    /// The record of the hardware an image asks that asks a processor and
    /// a boot disk beside its boot image's copies.
    const HARDWARE: &str = "hardware-minimum boot 0 memory 0 cores 1 disks 20000000000 nvme 0 \
                            ports 0 capabilities none\nhardware-recommended boot 0 memory 0 cores \
                            1 disks 20000000000 nvme 0 ports 0 capabilities none\nhardware-copies \
                            3\nhardware-above 2147483648 148897792\n";

    /// The floor of an image that holds its machine to none, as the image
    /// carries it.
    const NO_FLOOR: &[u8] = b"hardware-minimum boot 0 memory 0 cores 0 disks none nvme 0 ports 0 \
                              capabilities none\nhardware-recommended boot 0 memory 0 cores 0 \
                              disks none nvme 0 ports 0 capabilities none\n";

    /// The program run under `root`, a disk `named` where one is.
    fn run(root: &Path, named: &BTreeMap<String, std::path::PathBuf>) -> Result<(), Error> {
        run_saying(root, named, &AtItsStop::new(String::new()))
    }

    /// [`run`], how far it came kept in `said`.
    fn run_saying(
        root: &Path,
        named: &BTreeMap<String, std::path::PathBuf>,
        said: &AtItsStop,
    ) -> Result<(), Error> {
        installed(
            root,
            (named, atomos_hardware::cpuid::Processor::default()),
            (&atomos_output::Output::new(false), said),
        )
    }

    #[test]
    fn where_it_reads_and_lays_out_is_where_atomos_init_and_its_service_put_them() {
        // Requirement: M8.29, the program reads the ESP `atomos-init`
        // mounted and lays disks out in the directory its service hands it.
        // Technique: example. Oracle: `atomos-init`'s mount point, the
        // service's `RuntimeDirectory=`, the `setup` module's.
        assert_eq!(ESP, "/efi");
        assert_eq!(STAGED, "/run/atomos-setup");
        // The mark the restart is started on, in that directory, which the
        // service keeps past its run.
        assert_eq!(
            std::path::Path::new(atomos_installer::installation::INSTALLED).parent(),
            Some(std::path::Path::new(STAGED))
        );
    }

    #[test]
    fn a_machine_without_what_the_image_declares_is_refused_before_anything() {
        // Requirement: a file that does not read installs nothing (§7), and
        // an image whose vault opens at boot is refused before anything
        // else (roadmap M8.30, D-20261224-0120). Technique: partition -- the declaration
        // absent, refused; present and not as written, refused at its line;
        // read and keyed, refused with neither settings nor a started
        // system there; read, the entry systemd-boot started next, which
        // says where the settings are, then the settings, then what the
        // machine started from. Oracle: the order of the steps above.
        let root = tempfile::tempdir().expect("a directory");
        let said = |error: Error| atomos_error::said(&error);
        let absent = said(run(root.path(), &BTreeMap::new()).expect_err("nothing there"));
        assert!(
            absent.starts_with(&format!(
                "reading {}/usr/lib/atomos/installation, what the image declares",
                root.path().display()
            )),
            "{absent}"
        );
        let file = root.path().join("usr/lib/atomos/installation");
        crate::started::tests::made(&file, b"pool data 1 67108864 internal\n");
        let unread = said(run(root.path(), &BTreeMap::new()).expect_err("unread"));
        assert!(
            unread.starts_with("/usr/lib/atomos/installation, line 1: "),
            "{unread}"
        );
        crate::started::tests::made(
            &file,
            format!("machine box\nnaming itself\nkeyed\n{HARDWARE}pool data 1 67108864 internal\n")
                .as_bytes(),
        );
        let keyed = said(run(root.path(), &BTreeMap::new()).expect_err("keyed"));
        assert!(
            keyed.starts_with("box's vault opens at boot with the device's own key")
                && keyed.contains("installation bundle (05-setupbundle)")
                && keyed.contains("only once 06-setupseals builds it"),
            "{keyed}"
        );
        crate::started::tests::made(
            &file,
            format!("machine box\nnaming itself\n{HARDWARE}pool data 1 67108864 internal\n")
                .as_bytes(),
        );
        let entry = said(run(root.path(), &BTreeMap::new()).expect_err("no entry"));
        assert!(
            entry.contains("the entry systemd-boot says it started"),
            "{entry}"
        );
        crate::started::tests::made(
            &root
                .path()
                .join(atomos_init::esp::EFIVARS.trim_start_matches('/'))
                .join(atomos_init::slot::LOADER_ENTRY_SELECTED),
            &crate::started::tests::variable("atomos_20261223t0900z.efi@setup"),
        );
        let settings = said(run(root.path(), &BTreeMap::new()).expect_err("no settings"));
        assert!(
            settings.contains("EFI/ATOMOS/SETTINGS.YML, the settings on the ESP"),
            "{settings}"
        );
        crate::started::tests::made(
            &root
                .path()
                .join(ESP.trim_start_matches('/'))
                .join(atomos_installer::install::SETTINGS_ON_THE_ESP),
            b"hostname: box\n",
        );
        let started = said(run(root.path(), &BTreeMap::new()).expect_err("nothing started"));
        assert!(
            started.starts_with(&format!(
                "reading {}/sys/block, the kernel's block devices, among them the system it \
                 verified",
                root.path().display()
            )),
            "{started}"
        );
    }

    /// A machine under `root` started into Setup, whose image declares
    /// `declared` and whose ESP holds `settings`, and its disk `S1`: a file
    /// of 24 GiB, sparse, in `directory`.
    fn started(
        directory: &Path,
        declared: &str,
        settings: &str,
    ) -> (
        crate::started::tests::Laid,
        BTreeMap<String, std::path::PathBuf>,
    ) {
        let root = directory.join("root");
        let laid = crate::started::tests::laid(&root);
        crate::started::tests::made(
            &root.join(atomos_installer::declared::FILE.trim_start_matches('/')),
            declared.as_bytes(),
        );
        crate::started::tests::made(
            &root.join(atomos_hardware::requirements::FLOOR_IN_IMAGE.trim_start_matches('/')),
            NO_FLOOR,
        );
        crate::started::tests::made(
            &laid
                .esp
                .join(atomos_installer::install::SETTINGS_ON_THE_ESP),
            settings.as_bytes(),
        );
        // The machine's mount table, as the kernel writes it: its root alone,
        // no firmware's variables.
        crate::started::tests::made(
            &root.join(atomos_mounts::MOUNTINFO.trim_start_matches('/')),
            b"22 1 254:1 / / ro,relatime shared:1 - erofs /dev/mapper/root ro\n",
        );
        let disk = directory.join("disk.raw");
        std::fs::File::create(&disk)
            .and_then(|file| file.set_len(24 << 30))
            .expect("a disk of twenty-four gibibytes, sparse");
        (laid, BTreeMap::from([("S1".to_owned(), disk)]))
    }

    #[test]
    fn the_image_the_machine_started_is_installed_onto_the_disk_its_settings_name() {
        // Requirement: M8.29, Setup installs the image it started -- its UKI
        // beside the settings and the machine's ID on the disk's ESP -- onto
        // the disks the settings on its ESP name, by the installer's one
        // installation. Technique: example, end to end, of a class's device
        // laid out under a root of the test's, its one disk a file. Oracle:
        // the disk read back by the image crate's reader.
        let directory = tempfile::tempdir().expect("a directory");
        // No hostname: a class's device, the machine the image declares.
        let settings = "pools:\n  - pool: data\n    disks: [S1]\n";
        let (laid, named) = started(
            directory.path(),
            &format!("machine box\nnaming by-its-image\n{HARDWARE}pool data 1 67108864 internal\n"),
            settings,
        );
        // Written, and not started again: a disk that is a file is another
        // machine's, whose firmware this one has no entry of.
        let ended = run(&directory.path().join("root"), &named).expect_err("no boot entry");
        assert!(
            matches!(&ended, Error::NotFirst(why) if why.0.starts_with("a disk is a file")),
            "{}",
            atomos_error::said(&ended)
        );
        let disk = &named["S1"];
        let read = atomos_image::read::image(disk).expect("the disk read back");
        assert!(read.uki == laid.uki, "the disk starts another UKI");
        let esp = atomos_image::read::esp(disk).expect("its ESP");
        let file = |path: &str| {
            esp.files
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(path))
                .map(|(_, contents)| contents.clone())
        };
        assert_eq!(
            file("EFI/ATOMOS/SETTINGS.YML"),
            Some(settings.as_bytes().to_vec())
        );
        let id = file("EFI/ATOMOS/MACHINE.ID").expect("the machine's ID");
        assert_eq!(id.len(), 33, "{id:?}");
    }

    #[test]
    fn the_uki_written_is_the_one_admitted_whatever_the_esp_holds_by_then() {
        // Requirement: roadmap M8.51 -- what Setup writes is the UKI it
        // admitted, the bytes it read once: a file swapped on the ESP
        // between the check and the write is never what a disk starts.
        // Technique: fault injection between the two steps, the program's
        // own: what it read and admitted, then the ESP's UKI replaced by
        // other bytes, then the writing. Oracle: the disk read back by the
        // image crate's reader, and the bytes the machine started from.
        let directory = tempfile::tempdir().expect("a directory");
        let settings = "pools:\n  - pool: data\n    disks: [S1]\n";
        let (laid, named) = started(
            directory.path(),
            &format!("machine box\nnaming by-its-image\n{HARDWARE}pool data 1 67108864 internal\n"),
            settings,
        );
        let root = directory.path().join("root");
        let read = super::Read::under(&root).expect("read and admitted");
        let (at, admitted) = read.started.uki();
        assert_eq!(admitted, laid.uki.as_slice());
        let swapped = b"MZ another image, swapped in after the check".to_vec();
        std::fs::write(at, &swapped).expect("swapped");
        let ended = super::written(
            &root,
            &read,
            (&named, atomos_hardware::cpuid::Processor::default()),
            (
                &atomos_output::Output::new(false),
                &AtItsStop::new(String::new()),
            ),
        )
        .expect_err("no boot entry");
        assert!(
            matches!(&ended, Error::NotFirst(why) if why.0.starts_with("a disk is a file")),
            "{}",
            atomos_error::said(&ended)
        );
        let written = atomos_image::read::image(&named["S1"]).expect("the disk read back");
        assert!(
            written.uki == laid.uki,
            "the disk starts what the ESP held after the check"
        );
        assert!(written.uki != swapped);
    }

    #[test]
    fn from_the_medium_the_machine_whose_entry_started_it_is_installed_by_its_own_settings() {
        // Requirement: decision 0133 as amended 2026-12-26 -- the project's
        // medium starts Setup by a machine's entry, and Setup installs that
        // machine onto the disks its settings, beside its UKI on the
        // medium, name; an installed disk's settings are no medium's.
        // Technique: example, end to end, of a machine laid out under a
        // root of the test's as a medium starts it, its one disk a file.
        // Oracle: the disk read back by the image crate's reader -- the
        // medium's UKI, and the machine's settings on its ESP.
        let directory = tempfile::tempdir().expect("a directory");
        let settings = "hostname: box\npools:\n  - pool: data\n    disks: [S1]\n";
        let (laid, named) = started(
            directory.path(),
            &format!("machine box\nnaming itself\n{HARDWARE}pool data 1 67108864 internal\n"),
            "hostname: another\n",
        );
        let esp = &laid.esp;
        std::fs::remove_dir_all(esp.join(atomos_init::esp::BOOT_IMAGES)).expect("gone");
        crate::started::tests::made(
            &esp.join(atomos_image::installer::boot_image("box", "20261223t0900z")),
            &laid.uki,
        );
        crate::started::tests::made(
            &esp.join(atomos_image::installer::settings("box")),
            settings.as_bytes(),
        );
        crate::started::tests::made(
            &laid.efivars.join(atomos_init::slot::LOADER_ENTRY_SELECTED),
            &crate::started::tests::variable("box.conf"),
        );
        let ended = run(&directory.path().join("root"), &named).expect_err("no boot entry");
        assert!(
            matches!(&ended, Error::NotFirst(why) if why.0.starts_with("a disk is a file")),
            "{}",
            atomos_error::said(&ended)
        );
        let disk = &named["S1"];
        let read = atomos_image::read::image(disk).expect("the disk read back");
        assert!(read.uki == laid.uki, "the disk starts another UKI");
        let esp = atomos_image::read::esp(disk).expect("its ESP");
        let written = esp
            .files
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("EFI/ATOMOS/SETTINGS.YML"))
            .map(|(_, contents)| contents.clone());
        assert_eq!(
            written,
            Some(settings.as_bytes().to_vec()),
            "the machine's own"
        );
    }

    /// What the disk at `disk`'s ESP holds: its machine's ID and its
    /// settings.
    fn on_the_esp(disk: &Path) -> (Vec<u8>, Vec<u8>) {
        let esp = atomos_image::read::esp(disk).expect("its ESP");
        let file = |path: &str| {
            esp.files
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(path))
                .map_or_else(|| panic!("no {path}"), |(_, contents)| contents.clone())
        };
        (
            file("EFI/ATOMOS/MACHINE.ID"),
            file("EFI/ATOMOS/SETTINGS.YML"),
        )
    }

    #[test]
    fn a_disk_of_another_machine_s_installation_is_refused_and_the_machine_s_own_installed_again() {
        // Requirement: roadmap M8.50 -- before anything is written, a disk
        // the settings name that holds the atomos installation of another
        // machine is refused, nothing written; the chosen machine's own
        // disk is installed again. Technique: scenario, end to end -- the
        // disk installed for `other`, then the program run for `box` over
        // it, then for `other` again. Oracle: the disk's ESP read back --
        // the machine's ID Setup drew, and the settings -- and the refusal's
        // finding.
        let directory = tempfile::tempdir().expect("a directory");
        let declared = |machine: &str| {
            format!("machine {machine}\nnaming itself\n{HARDWARE}pool data 1 67108864 internal\n")
        };
        let settings = |machine: &str| {
            format!("hostname: {machine}\npools:\n  - pool: data\n    disks: [S1]\n")
        };
        let (laid, named) = started(directory.path(), &declared("other"), &settings("other"));
        let root = directory.path().join("root");
        let as_machine = |machine: &str| {
            crate::started::tests::made(
                &root.join(atomos_installer::declared::FILE.trim_start_matches('/')),
                declared(machine).as_bytes(),
            );
            crate::started::tests::made(
                &laid
                    .esp
                    .join(atomos_installer::install::SETTINGS_ON_THE_ESP),
                settings(machine).as_bytes(),
            );
        };
        let disk = &named["S1"];
        assert!(matches!(run(&root, &named), Err(Error::NotFirst(_))));
        let (first, other) = on_the_esp(disk);
        assert_eq!(other, settings("other").as_bytes());
        // Started for `box`, the disk `other`'s: refused, nothing written.
        as_machine("box");
        let refused = run(&root, &named).expect_err("refused");
        let said = atomos_error::said(&refused);
        assert!(
            matches!(
                &refused,
                Error::Installer(atomos_installer::Error::FrontEnd(why))
                    if why.downcast_ref::<super::OfAnotherMachine>().is_some()
            ),
            "{said}"
        );
        assert!(
            said.contains(
                "holds the atomos installation of other, whose partition table atomos wrote for \
                 another machine than box"
            ) && said.ends_with("(`disk-of-another-machine`)"),
            "{said}"
        );
        assert_eq!(on_the_esp(disk), (first.clone(), other.clone()));
        // Started for `other` again: its own disk, installed anew.
        as_machine("other");
        assert!(matches!(run(&root, &named), Err(Error::NotFirst(_))));
        let (again, settings_again) = on_the_esp(disk);
        assert_ne!(again, first, "a new installation draws a new ID");
        assert_eq!(settings_again, settings("other").as_bytes());
    }

    #[test]
    fn a_disk_of_a_class_device_named_by_nobody_is_refused_to_another_machine() {
        // Requirement: roadmap M8.50 (setupconsent review, finding 1): the
        // disk of a class's device, whose settings name no machine, is
        // another machine's by its table -- refused to `box`, nothing
        // written. Technique: scenario, end to end -- the disk installed
        // for the device `desk01`, then the program run for `box` over it.
        // Oracle: the disk's ESP read back, and the refusal's words.
        let directory = tempfile::tempdir().expect("a directory");
        let device = "pools:\n  - pool: data\n    disks: [S1]\n";
        let (laid, named) = started(
            directory.path(),
            &format!(
                "machine desk01\nnaming by-its-image\n{HARDWARE}pool data 1 67108864 internal\n"
            ),
            device,
        );
        let root = directory.path().join("root");
        let disk = &named["S1"];
        assert!(matches!(run(&root, &named), Err(Error::NotFirst(_))));
        let before = on_the_esp(disk);
        crate::started::tests::made(
            &root.join(atomos_installer::declared::FILE.trim_start_matches('/')),
            format!("machine box\nnaming itself\n{HARDWARE}pool data 1 67108864 internal\n")
                .as_bytes(),
        );
        crate::started::tests::made(
            &laid
                .esp
                .join(atomos_installer::install::SETTINGS_ON_THE_ESP),
            format!("hostname: box\n{device}").as_bytes(),
        );
        let refused = atomos_error::said(&run(&root, &named).expect_err("refused"));
        assert!(
            refused.contains(
                "holds an atomos installation that names no machine, whose partition table \
                 atomos wrote for another machine than box"
            ),
            "{refused}"
        );
        assert_eq!(on_the_esp(disk), before);
    }

    /// What a disk installed for `owner` on the serial `S1` holds, its
    /// settings naming `named`.
    fn installed_for(owner: &str, named: Option<&str>) -> atomos_installer::contents::Holds {
        atomos_installer::contents::Holds::Atomos {
            disk: atomos_installer::layout::disk_guid(owner, "S1"),
            machine: named.map(str::to_owned),
        }
    }

    /// A disk of the pool `data` at `/dev/sdb`, its serial `S1`, holding
    /// `holds`.
    fn target(holds: atomos_installer::contents::Holds) -> atomos_installer::install::Target {
        atomos_installer::install::Target {
            pool: "data".to_owned(),
            member: 1,
            partition: atomos_image::gpt::Guid::from_bytes([1; 16]),
            serial: "S1".to_owned(),
            identification: atomos_installer::serial::Identification::BySerial,
            path: std::path::PathBuf::from("/dev/sdb"),
            bytes: 24 << 30,
            sector: atomos_image::sector::Size::Bytes512,
            device: true,
            numbers: (8, 16),
            said: "QEMU HARDDISK, 24.0 GiB, serial S1".to_owned(),
            holds,
        }
    }

    #[test]
    fn each_disk_is_named_with_what_it_holds_before_one_of_another_machine_is_refused() {
        // Requirement: roadmap M8.50, Setup says before anything is written
        // each disk it writes over and what it holds; the refusal says the
        // disk, the machine whose installation it holds and the one
        // installed, and its finding. Technique: example. Oracle: the
        // words written out.
        use atomos_installer::contents::Holds;
        use atomos_installer::installation::FrontEnd as _;
        let output = atomos_output::Output::new(false);
        let said = AtItsStop::new(String::new());
        let mut setup = super::Setup::new(
            std::path::PathBuf::from("/nowhere"),
            "box.conf".to_owned(),
            (&output, &said),
        );
        let refused = setup
            .confirmed(
                "box",
                &[
                    target(Holds::Nothing),
                    target(installed_for("other", Some("other"))),
                ],
            )
            .expect_err("another machine's");
        assert_eq!(
            atomos_error::said(&refused),
            "/dev/sdb (QEMU HARDDISK, 24.0 GiB, serial S1), the disk S1 of the pool data, holds \
             the atomos installation of other, whose partition table atomos wrote for another \
             machine than box: atomos Setup never writes over another machine's installation, \
             and nothing has been written -- name box's own disks in its settings \
             (`disk-of-another-machine`)"
        );
        // One whose settings name no machine -- another class device's, or
        // settings damaged -- is refused by its table all the same.
        let unnamed = setup
            .confirmed("box", &[target(installed_for("desk01", None))])
            .expect_err("another machine's, named by nobody");
        assert!(
            atomos_error::said(&unnamed)
                .contains("holds an atomos installation that names no machine, whose partition"),
            "{}",
            atomos_error::said(&unnamed)
        );
        // The machine's own, whatever its settings name, is written again.
        assert!(
            setup
                .confirmed(
                    "box",
                    &[
                        target(installed_for("box", Some("box"))),
                        target(installed_for("box", None))
                    ]
                )
                .is_ok()
        );
    }

    #[test]
    fn what_stops_setup_is_said_with_the_way_out_last() {
        // Requirement: the brief's item 5 -- after Setup stops short, its
        // last line is the step a person at the machine can take to leave
        // it. Technique: example. Oracle: the lines written out.
        let said = super::stopped(&Error::NotFirst(atomos_installer::install::Unwritten(
            "a disk is a file".to_owned(),
        )));
        let lines: Vec<&str> = said.lines().collect();
        assert_eq!(
            lines.last(),
            Some(&"Nothing more happens here: hold the power button until the machine turns off.")
        );
        assert!(lines[0].starts_with("every disk is installed, and no boot entry was written"));
    }

    #[test]
    fn a_stop_before_the_first_write_says_nothing_was_written_and_one_after_how_far_it_came() {
        // Requirement: roadmap M8.50 (the setupconsent review, finding 2) --
        // stopped before its first write, Setup says nothing was written;
        // from its first write on, that it ended as a power cut would, the
        // disks it was writing over, and that the machine is not taken as
        // installed. Technique: state-transition, the front end's moments
        // in the installation's order -- a disk refused, the disks
        // confirmed, and where they are laid out asked, the last moment
        // before the first write. Oracle: that order
        // (`atomos_installer::installation::installed`).
        use atomos_installer::contents::Holds;
        use atomos_installer::installation::FrontEnd as _;
        let output = atomos_output::Output::new(false);
        let said = AtItsStop::new(super::at_its_stop(super::Reached::Reading));
        let mut setup = super::Setup::new(
            std::path::PathBuf::from("/nowhere"),
            "box.conf".to_owned(),
            (&output, &said),
        );
        let before = "atomos Setup was stopped before it wrote anything: no disk has been written";
        assert_eq!(said.said(), before);
        setup
            .confirmed("box", &[target(installed_for("other", Some("other")))])
            .expect_err("another machine's");
        assert_eq!(said.said(), before);
        setup
            .confirmed("box", &[target(Holds::Nothing)])
            .expect("confirmed");
        assert_eq!(said.said(), before);
        setup.staging().expect("laid out in memory");
        let within = said.said();
        assert!(
            within.starts_with(
                "atomos Setup was stopped while it wrote over /dev/sdb (the disk S1): it ended at \
                 once, as a power cut would, and the lines before say how far it came -- the \
                 machine is not taken as installed and not started again"
            ),
            "{within}"
        );
    }

    #[test]
    fn a_disk_a_stop_cut_short_is_not_taken_as_installed_and_its_next_start_installs_it_again() {
        // Requirement: roadmap M8.50 (the setupconsent review, finding 2) --
        // a stop while Setup writes leaves a disk as a power cut would and
        // the machine not marked installed; its next start treats the disk
        // by the rule it has for every disk: read by the partition table at
        // its front, which the writer writes first -- this machine's own
        // once that was written, so installed again, and another
        // machine's to any other. Technique: scenario -- what Setup writes
        // onto a disk, cut short within its ESP as a stop leaves it, then
        // Setup started again. Oracle: the writer's order, front to back
        // (`atomos_installer::device`), the mark the restart's condition
        // names, and the disk's table and ESP read back.
        use std::io::Read as _;
        let directory = tempfile::tempdir().expect("a directory");
        let settings = "hostname: box\npools:\n  - pool: data\n    disks: [S1]\n";
        let (_laid, named) = started(
            directory.path(),
            &format!("machine box\nnaming itself\n{HARDWARE}pool data 1 67108864 internal\n"),
            settings,
        );
        let root = directory.path().join("root");
        let said = AtItsStop::new(String::new());
        // What Setup writes, whole, and what a stop says once it has.
        let whole = &named["S1"];
        assert!(matches!(
            run_saying(&root, &named, &said),
            Err(Error::NotFirst(_))
        ));
        assert!(
            said.said().starts_with(
                "atomos Setup was stopped once every disk was installed and read back"
            ),
            "{}",
            said.said()
        );
        let (first, _) = on_the_esp(whole);
        // The same onto another disk as far as a stop let it: past its
        // partition table, a mebibyte into its ESP.
        let sector = atomos_image::sector::Size::Bytes512;
        let mut front = vec![0; atomos_image::gpt::front_bytes(sector)];
        std::fs::File::open(whole)
            .and_then(|mut file| file.read_exact(&mut front))
            .expect("its front");
        let table = atomos_image::gpt::read(&front, sector).expect("its table");
        let esp = table
            .held()
            .into_iter()
            .find(|partition| partition.kind == atomos_image::gpt::Kind::EfiSystem.guid())
            .expect("an ESP");
        let cut = esp.extent.first() * sector.bytes() + (1 << 20);
        let cut_short = directory.path().join("cut-short.raw");
        let mut written = std::fs::File::create(&cut_short).expect("a disk");
        std::io::copy(
            &mut std::fs::File::open(whole).expect("opened").take(cut),
            &mut written,
        )
        .expect("written as far as the stop let it");
        written.set_len(24 << 30).expect("its size");
        // Not taken as installed: no mark the restart's condition names.
        assert!(
            !root
                .join(atomos_installer::installation::INSTALLED.trim_start_matches('/'))
                .exists()
        );
        // Read as the next start reads it: this machine's own by its table,
        // another machine's to any other.
        let holds = atomos_installer::contents::read(
            &std::fs::File::open(&cut_short).expect("opened"),
            sector,
            24 << 30,
        )
        .expect("read");
        assert!(
            matches!(
                holds,
                atomos_installer::contents::Holds::Atomos { disk, .. }
                    if disk == atomos_installer::layout::disk_guid("box", "S1")
            ),
            "{holds:?}"
        );
        assert!(!holds.of_another("box", "S1"));
        assert!(holds.of_another("gw", "S1"));
        // Started into Setup again: installed again, whole.
        let again = BTreeMap::from([("S1".to_owned(), cut_short.clone())]);
        assert!(matches!(run(&root, &again), Err(Error::NotFirst(_))));
        let (id, kept) = on_the_esp(&cut_short);
        assert_ne!(id, first, "a new installation draws a new ID");
        assert_eq!(kept, settings.as_bytes());
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Roadmap M8.50: for any machine chosen and any disks its settings
        /// name, each holding what it may, Setup goes on exactly where no
        /// disk holds the atomos installation of another machine -- the
        /// chosen machine's own disks, blank ones and other systems'
        /// always written, another machine's never, whatever its settings
        /// name or whether they name one.
        #[test]
        fn setup_writes_exactly_where_no_disk_is_another_machine_s(
            chosen in proptest::sample::select(vec!["box", "gw"]),
            held in proptest::collection::vec(
                proptest::prop_oneof![
                    proptest::strategy::Just((atomos_installer::contents::Holds::Nothing, None)),
                    proptest::strategy::Just((atomos_installer::contents::Holds::Partitions, None)),
                    (
                        proptest::sample::select(vec!["box", "gw", "desk01"]),
                        proptest::option::of(proptest::sample::select(vec!["box", "gw", "desk01"])),
                    )
                        .prop_map(|(owner, named)| (installed_for(owner, named), Some(owner))),
                ],
                1..4,
            ),
        ) {
            use atomos_installer::installation::FrontEnd as _;
            let output = atomos_output::Output::new(false);
            let said = AtItsStop::new(String::new());
            let mut setup = super::Setup::new(
                std::path::PathBuf::from("/nowhere"),
                "box.conf".to_owned(),
                (&output, &said),
            );
            let targets: Vec<_> = held.iter().map(|(holds, _)| target(holds.clone())).collect();
            let another = held
                .iter()
                .any(|(_, owner)| owner.is_some_and(|owner| owner != chosen));
            proptest::prop_assert_eq!(setup.confirmed(chosen, &targets).is_err(), another);
        }
    }

    #[test]
    fn setup_holds_the_next_start_while_it_waits_and_lets_it_go_once_its_disks_are_found() {
        // Requirement: the one-shot entry is spent only once the disks were
        // found (setupinstall review, finding 4). Technique: the front
        // end's moments in order on a directory standing for efivarfs --
        // found with no wait, a wait then found, a wait where the variables
        // are not there. Oracle: systemd-boot's encoding (four bytes of
        // attributes, UTF-16LE ended by a nought) and efivarfs's deletion,
        // a write of the attributes alone, through what made it.
        use atomos_installer::installation::FrontEnd as _;
        let directory = tempfile::tempdir().expect("a directory");
        let one_shot = directory
            .path()
            .join(atomos_init::slot::LOADER_ENTRY_ONE_SHOT);
        let settings = atomos_settings::Settings::read("hostname: box\n").expect("settings");
        let whose = atomos_installer::install::Destination::This;
        let output = atomos_output::Output::new(false);
        let said = AtItsStop::new(String::new());
        let mut setup = super::Setup::new(
            directory.path().to_path_buf(),
            "atomos_20261223t0900z.efi@setup".to_owned(),
            (&output, &said),
        );
        setup.found(&settings, &whose).expect("nothing held");
        // Made only by the wait, and only where nothing made it before:
        // the variable is created exclusively (O_EXCL), so the wait's
        // success says no earlier moment held the next start.
        setup.waiting(&["S1"]).expect("held");
        // A stop while it waits says the next start is Setup's again.
        assert!(
            said.said().ends_with(
                "no disk has been written, and the machine's next start is atomos Setup again"
            ),
            "{}",
            said.said()
        );
        setup.found(&settings, &whose).expect("let go");
        assert!(
            said.said()
                .ends_with("before it wrote anything: no disk has been written")
        );
        let mut expected = vec![7, 0, 0, 0];
        expected.extend(
            "atomos_20261223t0900z.efi@setup\0"
                .encode_utf16()
                .flat_map(u16::to_le_bytes),
        );
        expected.extend([7, 0, 0, 0]);
        assert_eq!(std::fs::read(&one_shot).expect("written"), expected);
        let mut nowhere = super::Setup::new(
            directory.path().join("nothing"),
            "atomos_20261223t0900z.efi@setup".to_owned(),
            (&output, &said),
        );
        let said = atomos_error::said(&nowhere.waiting(&["S1"]).expect_err("no variables"));
        assert!(said.starts_with("making "), "{said}");
        // Where somebody chose the next start before, it is left to them,
        // and a stop while Setup waits says nothing of it.
        std::fs::write(&one_shot, b"theirs").expect("chosen before");
        let theirs = AtItsStop::new("before".to_owned());
        let mut left = super::Setup::new(
            directory.path().to_path_buf(),
            "atomos_20261223t0900z.efi@setup".to_owned(),
            (&output, &theirs),
        );
        left.waiting(&["S1"]).expect("left to them");
        assert_eq!(std::fs::read(&one_shot).expect("kept"), b"theirs");
        assert_eq!(theirs.said(), "before");
    }

    #[test]
    fn a_machine_is_started_again_only_where_its_own_disks_have_a_boot_entry() {
        // Requirement: the firmware would start the medium again where no
        // boot entry was written (setupinstall review, finding 2): Setup
        // ends 1, saying why, and succeeds -- its restart following on its
        // mark -- only with an entry written. Technique: partition -- an
        // entry written, none, an entry written and no mark to be made.
        // Oracle: the result, the mark the restart's condition names, and
        // the error's words.
        let directory = tempfile::tempdir().expect("a directory");
        let mark = directory
            .path()
            .join(atomos_installer::installation::INSTALLED.trim_start_matches('/'));
        let written = || atomos_installer::install::Written {
            number: 0x0004,
            named: Ok(0x0001),
        };
        assert!(super::restarted(directory.path(), Ok(vec![written()])).is_ok());
        assert_eq!(
            std::fs::read_to_string(&mark).expect("marked"),
            "installed\n"
        );
        std::fs::remove_file(&mark).expect("taken away");
        std::fs::remove_dir(mark.parent().expect("its directory")).expect("taken away");
        std::fs::write(mark.parent().expect("its directory"), "in the way").expect("written");
        let unmarked = atomos_error::said(
            &super::restarted(directory.path(), Ok(vec![written()])).expect_err("no mark"),
        );
        assert!(
            unmarked.starts_with("every disk is installed and its boot entry is first, and ")
                && unmarked.contains("the machine is not started again"),
            "{unmarked}"
        );
        let elsewhere = tempfile::tempdir().expect("a directory");
        let ended = super::restarted(
            elsewhere.path(),
            Err(atomos_installer::install::Unwritten(
                "this machine was not started by UEFI".to_owned(),
            )),
        )
        .expect_err("no entry");
        assert!(
            !elsewhere
                .path()
                .join(atomos_installer::installation::INSTALLED.trim_start_matches('/'))
                .exists(),
            "no mark without an entry"
        );
        let said = atomos_error::said(&ended);
        assert_eq!(
            said,
            "every disk is installed, and no boot entry was written -- this machine was not \
             started by UEFI: the machine is not started again, as its firmware would start what \
             it started before; choose the disk in its boot menu"
        );
    }
}
