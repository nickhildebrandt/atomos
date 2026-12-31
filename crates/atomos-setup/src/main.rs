// SPDX-License-Identifier: Apache-2.0

//! `atomos-setup`: atomos Setup's install program (roadmap M8.29), which
//! its service runs once `atomos-setup.target` is reached (decision 0260).
//! It installs the image the machine started from onto the disks the
//! settings on its ESP name -- an installed disk's, or, on the project's
//! installation medium, the settings of the machine whose entry started it
//! ([`started::Origin`]), the choice of that entry in the medium's menu the
//! consent to install it onto blank disks (decision 0133 as amended
//! 2026-12-27 and 2026-12-30). Before anything is written it reads what
//! each disk holds and names it (roadmap M8.50), and erases nothing a
//! disk holds before its word -- the name of the machine found on it, or
//! its serial -- is typed out at the console within half an hour
//! (`atomos_installer::erasure`, realuse-r4-1): on a machine installed
//! already it offers first the update that keeps its data (Q-471), which it
//! does not make yet, and a new installation only as a second choice of
//! its own ([`Setup::confirmed`]): the UKI and the system as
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
use atomos_uefi_variables::Variables;

/// Where `atomos-init` mounted the ESP the machine started from, which
/// holds the UKI that started it, its boot loader and its settings.
const ESP: &str = atomos_boot_disk::esp::RUNNING_AT;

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
                (&output, &said, &|question: &str, word: &str| {
                    atomos_tui::confirm_beside_a_log(
                        question,
                        word,
                        atomos_installer::erasure::ANSWERED_WITHIN,
                    )
                }),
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
    /// Writing the disks named, which erases them, from its first write on.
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
/// front, the first thing the writer writes: one the writing had reached
/// holds this machine's installation
/// ([`atomos_installer::contents::Holds::of_this`]), whose erasure the
/// machine's name confirms again ([`Setup::erased`]).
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
             disk by the partition table at its front, which is written first: one the writing \
             had not reached as it found it before, one it had as this machine's own, which it \
             erases again once the machine's name is typed out",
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

/// How a person at the machine confirms an erasure: the question, and the
/// one word that confirms it -- yes, no, or why nobody answered
/// ([`atomos_tui::confirm_beside_a_log`] at the console, for
/// [`atomos_installer::erasure::ANSWERED_WITHIN`] at most).
type Ask<'a> = &'a dyn Fn(&str, &str) -> Result<bool, atomos_tui::Error>;

/// atomos Setup as the installation's front end: the disks laid out in the
/// memory it runs in, each disk it erases named before anything is
/// written and nothing a disk holds written over before a person confirmed
/// it ([`Setup::confirmed`]), and its own entry the machine's next start
/// while it waits for a disk ([`one_shot`]).
struct Setup<'o> {
    /// The firmware's variables.
    efivars: Variables,
    /// The entry systemd-boot started, and the version it installs.
    entry: (String, String),
    /// The next start, while Setup holds it.
    armed: Option<one_shot::Armed>,
    /// Where it says what it does.
    output: &'o Output,
    /// What it says where a stop ends it, kept up to date as it goes.
    said: AtItsStop,
    /// How a person confirms an erasure.
    ask: Ask<'o>,
    /// Each disk it erases, named, once confirmed.
    disks: Vec<String>,
}

impl<'o> Setup<'o> {
    /// Setup on the machine whose firmware's variables are `efivars`,
    /// started as the entry `entry` of `version`, saying what it does on
    /// `output`, asking a person as `ask` asks and, where a stop ends it,
    /// keeping how far it came in `said`.
    fn new(
        efivars: Variables,
        (entry, version): (String, String),
        (output, said, ask): (&'o Output, &AtItsStop, Ask<'o>),
    ) -> Self {
        Self {
            efivars,
            entry: (entry, version),
            armed: None,
            output,
            said: said.clone(),
            ask,
            disks: Vec::new(),
        }
    }

    /// What the disks of `targets` hold, said before anything is written,
    /// and written over only as a person at the console confirms it, by
    /// the one erasure's questions (`atomos_installer::erasure::confirmed`):
    /// blank disks go on; on a machine installed already the update that
    /// keeps its data is offered first (Q-471), and as atomos Setup does not
    /// make it yet, it says what to do instead; a new installation -- there,
    /// and over anything else a disk holds -- goes on only once each disk's
    /// word is typed out, each question saying how long it waits and until
    /// when ([`waiting`]).
    ///
    /// # Errors
    ///
    /// `atomos_installer::erasure::Unconfirmed` where a word was not typed
    /// out in time, or nobody could be asked; what the console said where
    /// it could not be read.
    fn erased(&self, machine: &str, targets: &[Target]) -> Result<(), atomos_installer::Error> {
        use atomos_installer::erasure::{Answer, Asking, Found, Question, confirmed};
        let ask = |question: &Question| {
            let asked = format!("{question} {}", waiting(std::time::SystemTime::now()));
            match (self.ask)(&asked, question.word.typed()) {
                Ok(true) => Ok(Answer::Typed),
                Ok(false) => Ok(Answer::Other),
                Err(atomos_tui::Error::Unattended(_)) => Ok(Answer::Nobody),
                Err(atomos_tui::Error::Unanswered { .. }) => Ok(Answer::Unanswered),
                Err(error) => Err(atomos_installer::Error::FrontEnd(Box::new(error))),
            }
        };
        let keeping = format!(
            "to keep {machine}'s data, take this medium out and start {machine} from its disks; \
             `atomos publish` brings it this version where {machine} runs a receiver of versions"
        );
        confirmed(
            &Found::of(machine, targets),
            self.output,
            &Asking {
                program: "atomos Setup",
                version: &self.entry.1,
                keeping: &keeping,
                ask: Some(&ask),
            },
        )
    }
}

/// What atomos Setup says it waits for as it asks, at `now` by the
/// machine's clock, and until when: the question's time
/// ([`atomos_installer::erasure::ANSWERED_WITHIN`]) and the clock's time it
/// ends at, in UTC, as the machine keeps it -- said at once, on the console
/// and in the journal, so that a machine nobody attends says what it waits
/// for.
fn waiting(now: std::time::SystemTime) -> String {
    let within = atomos_installer::erasure::ANSWERED_WITHIN;
    let until = now
        .checked_add(within)
        .and_then(|until| until.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |since| since.as_secs());
    format!(
        "atomos Setup waits {} minutes for it, until {:02}:{:02} UTC by this machine's clock; \
         unanswered, nothing is written.",
        within.as_secs() / 60,
        until / 3600 % 24,
        until / 60 % 60
    )
}

/// What holding the next start refused, as the installation stops on it.
fn front_end(error: one_shot::Error) -> atomos_installer::Error {
    atomos_installer::Error::FrontEnd(Box::new(error))
}

impl FrontEnd for Setup<'_> {
    fn waiting(&mut self, _missing: &[&str]) -> Result<(), atomos_installer::Error> {
        self.armed = one_shot::Armed::of(&self.efivars, &self.entry.0).map_err(front_end)?;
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

    /// The machine chosen in the medium's menu is the consent to install it
    /// onto blank disks (decision 0133 as amended 2026-12-27); before
    /// anything is written, whatever a disk holds is said and written over
    /// only as a person confirms it ([`Setup::erased`]); then each disk
    /// written over is named -- what it is, by the one description, and
    /// what it holds.
    fn confirmed(
        &mut self,
        machine: &str,
        targets: &[Target],
    ) -> Result<(), atomos_installer::Error> {
        self.erased(machine, targets)?;
        for target in targets {
            self.output.note(&format!(
                "atomos Setup erases {} ({}), {target}, which {}",
                target.path.display(),
                target.said,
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
/// `said` for a stop ([`at_its_stop`]), a person at the machine asked as
/// `ask` asks before anything a disk holds is written over -- at the
/// console, in the program: each disk found by its serial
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
    (output, said, ask): (&Output, &AtItsStop, Ask<'_>),
) -> Result<(), Error> {
    written(
        root,
        &Read::under(root)?,
        (named, processor),
        (output, said, ask),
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
    efivars: Variables,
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
        let efivars = Variables::under(root);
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
    (output, said, ask): (&Output, &AtItsStop, Ask<'_>),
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
        efivars: efivars.clone(),
        mounts: &mounts,
    };
    let mut front = Setup::new(
        efivars.clone(),
        (started.entry().to_owned(), system.version.to_owned()),
        (output, said, ask),
    );
    // The running image's certificates, which admitted the UKI it
    // started (`started`): what tells this project's installations on the
    // disks.
    let signers = atomos_image::admission::signers(root).ok();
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
                signers: signers.as_ref(),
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
/// installed (`atomos-setup-restart.service`, started by
/// [`installation::INSTALLED`] and run on it alone): only where a boot
/// entry for its disks was written first in its boot order, as the
/// firmware then starts what was installed -- marked so, the program's last
/// act, which starts the restart whatever systemd says of the program. With
/// none, whatever the reason, it would start what it started before -- the
/// medium -- so Setup fails, saying why, and marks nothing.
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

    use atomos_uefi_variables::Variables;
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

    /// The program run under `root`, a disk `named` where one is, nobody
    /// at the console to ask.
    fn run(root: &Path, named: &BTreeMap<String, std::path::PathBuf>) -> Result<(), Error> {
        run_answered(root, named, &nobody)
    }

    /// [`run`], `ask` answering whoever is asked.
    fn run_answered(
        root: &Path,
        named: &BTreeMap<String, std::path::PathBuf>,
        ask: super::Ask<'_>,
    ) -> Result<(), Error> {
        run_saying(root, named, (&AtItsStop::new(String::new()), ask))
    }

    /// [`run_answered`], how far it came kept in `said`.
    fn run_saying(
        root: &Path,
        named: &BTreeMap<String, std::path::PathBuf>,
        (said, ask): (&AtItsStop, super::Ask<'_>),
    ) -> Result<(), Error> {
        installed(
            root,
            (named, atomos_hardware::cpuid::Processor::default()),
            (&atomos_output::Output::new(false), said, ask),
        )
    }

    /// Nobody at the console: what the program meets where its standard
    /// input is no terminal.
    fn nobody(question: &str, _: &str) -> Result<bool, atomos_tui::Error> {
        Err(atomos_tui::Error::Unattended(question.to_owned()))
    }

    /// A person who types `typed` at the console, whatever is asked.
    fn typing(typed: &str) -> impl Fn(&str, &str) -> Result<bool, atomos_tui::Error> + '_ {
        move |_, word| Ok(typed == word)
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
            format!(
                "machine box\nnaming itself\nkeyed\n{HARDWARE}boot 1\npool data 1 67108864 internal\n"
            )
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
            format!(
                "machine box\nnaming itself\n{HARDWARE}boot 1\npool data 1 67108864 internal\n"
            )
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
                .join(atomos_uefi_variables::EFIVARS.trim_start_matches('/'))
                .join(atomos_uefi_identifiers::Variable::LOADER_ENTRY_SELECTED.file_name()),
            &crate::started::tests::variable("atomos_20261223t0900z-setup.conf"),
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
        // installation. Technique: example, end to end, of a class's machine
        // laid out under a root of the test's, its one disk a file. Oracle:
        // the disk read back by the image crate's reader.
        let directory = tempfile::tempdir().expect("a directory");
        // No hostname: a class's machine, the machine the image declares.
        let settings = "boot: [S1]\npools:\n  - pool: data\n    disks: [S1]\n";
        let (laid, named) = started(
            directory.path(),
            &format!(
                "machine box\nnaming by-its-image\n{HARDWARE}boot 1\npool data 1 67108864 internal\n"
            ),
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
        let settings = "boot: [S1]\npools:\n  - pool: data\n    disks: [S1]\n";
        let (laid, named) = started(
            directory.path(),
            &format!(
                "machine box\nnaming by-its-image\n{HARDWARE}boot 1\npool data 1 67108864 internal\n"
            ),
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
                &nobody,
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
        let settings = "hostname: box\nboot: [S1]\npools:\n  - pool: data\n    disks: [S1]\n";
        let (laid, named) = started(
            directory.path(),
            &format!(
                "machine box\nnaming itself\n{HARDWARE}boot 1\npool data 1 67108864 internal\n"
            ),
            "hostname: another\n",
        );
        let esp = &laid.esp;
        // The installed version's UKI taken away by its name: the directory
        // holds the machine's ID beside it.
        std::fs::remove_file(
            esp.join(atomos_boot_disk::esp::BOOT_IMAGES)
                .join("atomos_20261223t0900z.efi"),
        )
        .expect("gone");
        crate::started::tests::made(
            &esp.join(atomos_image::installer::boot_image("box", "20261223t0900z")),
            &laid.uki,
        );
        crate::started::tests::made(
            &esp.join(atomos_image::installer::settings("box")),
            settings.as_bytes(),
        );
        crate::started::tests::made(
            &laid
                .efivars
                .join(atomos_uefi_identifiers::Variable::LOADER_ENTRY_SELECTED.file_name()),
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
    fn nothing_a_disk_holds_is_written_over_until_its_word_is_typed_out() {
        // Requirement: realuse-r4-1 (the coordinator's rulings 1-3) -- a
        // disk that holds anything, another machine's installation or the
        // machine's own, is written over only once the machine's name is
        // typed out at the console; nobody there, another word or Enter
        // alone write nothing. Technique: scenario, end to end -- the disk
        // installed for `other`; the program run for `box` over it with
        // nobody to ask, `other` typed, then `box`; then for `box` again
        // over its own installation, Enter alone and then `box`. Oracle:
        // the disk's ESP read back -- the machine's ID drawn, the settings
        // -- and the refusal's words and finding.
        let directory = tempfile::tempdir().expect("a directory");
        let declared = |machine: &str| {
            format!(
                "machine {machine}\nnaming itself\n{HARDWARE}boot 1\npool data 1 67108864 internal\n"
            )
        };
        let settings = |machine: &str| {
            format!("hostname: {machine}\nboot: [S1]\npools:\n  - pool: data\n    disks: [S1]\n")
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
        // Started for `box`, the disk `other`'s: nothing written until
        // `other` is typed -- the name found on the disk, never the one
        // installed, which a habit would type.
        as_machine("box");
        let refused = run(&root, &named).expect_err("nobody to ask");
        let said = atomos_error::said(&refused);
        assert!(
            matches!(
                &refused,
                Error::Installer(atomos_installer::Error::FrontEnd(why))
                    if why.downcast_ref::<atomos_installer::erasure::Unconfirmed>().is_some()
            ),
            "{said}"
        );
        assert_eq!(
            said,
            format!(
                "nothing has been written: installing box anew erases everything on {}, which \
                 only other typed out confirms, and there is no terminal or console to ask on \
                 (`erasure-unconfirmed`)",
                disk.display()
            )
        );
        assert_eq!(on_the_esp(disk), (first.clone(), other.clone()));
        let refused = run_answered(&root, &named, &typing("box")).expect_err("not its name");
        assert!(
            atomos_error::said(&refused).ends_with(
                "which only other typed out confirms, and it was not typed \
                 (`erasure-unconfirmed`)"
            ),
            "{}",
            atomos_error::said(&refused)
        );
        assert_eq!(on_the_esp(disk), (first.clone(), other));
        assert!(matches!(
            run_answered(&root, &named, &typing("other")),
            Err(Error::NotFirst(_))
        ));
        let (installed, settings_box) = on_the_esp(disk);
        assert_ne!(installed, first, "a new installation draws a new ID");
        assert_eq!(settings_box, settings("box").as_bytes());
        // Started for `box` again, over its own installation: Enter alone
        // writes nothing; its name installs it anew.
        let refused = run_answered(&root, &named, &typing("")).expect_err("Enter alone");
        assert!(
            atomos_error::said(&refused).contains("it was not typed"),
            "{}",
            atomos_error::said(&refused)
        );
        assert_eq!(on_the_esp(disk), (installed.clone(), settings_box));
        assert!(matches!(
            run_answered(&root, &named, &typing("box")),
            Err(Error::NotFirst(_))
        ));
        assert_ne!(on_the_esp(disk).0, installed, "installed anew");
    }

    /// What a disk installed for `owner` on the serial `S1` holds, whole,
    /// its settings naming `named`.
    fn installed_for(owner: &str, named: Option<&str>) -> atomos_installer::contents::Holds {
        atomos_installer::contents::Holds::Atomos {
            disk: atomos_installer::layout::disk_guid(owner, "S1"),
            record: true,
            machine: named.map(str::to_owned),
            versions: vec!["20261229t1000z".to_owned()],
            // What its pools' members hold is said by the installer's
            // reader, and tested there.
            members: vec![atomos_installer::contents::Member {
                bytes: 1 << 30,
                content: atomos_pools_model::Content::Empty,
            }],
        }
    }

    /// Setup for `box`, started as the medium's entry of version
    /// `20261230t0800z`, saying what it does on `output`, asking as `ask`
    /// asks.
    fn front<'o>(
        output: &'o atomos_output::Output,
        said: &AtItsStop,
        ask: super::Ask<'o>,
    ) -> super::Setup<'o> {
        super::Setup::new(
            Variables::at("/nowhere"),
            ("box.conf".to_owned(), "20261230t0800z".to_owned()),
            (output, said, ask),
        )
    }

    /// A disk of the pool `data` at `/dev/sdb`, its serial `S1`, holding
    /// `holds`.
    fn target(holds: atomos_installer::contents::Holds) -> atomos_installer::install::Target {
        atomos_installer::install::Target {
            role: atomos_settings::Role::Member(atomos_installer::install::Member {
                pool: "data".to_owned(),
                number: 1,
                partition: atomos_boot_disk::gpt::Guid::from_bytes([1; 16]),
            }),
            serial: "S1".to_owned(),
            identification: atomos_installer::serial::Identification::BySerial,
            path: std::path::PathBuf::from("/dev/sdb"),
            bytes: 24 << 30,
            sector: atomos_boot_disk::sector::Size::Bytes512,
            device: true,
            numbers: (8, 16),
            said: "QEMU HARDDISK, 24.0 GiB, serial S1".to_owned(),
            holds,
        }
    }

    #[test]
    fn a_machine_installed_already_is_offered_the_update_that_keeps_its_data_first() {
        // Requirement: realuse-r4-1, the coordinator's ruling 2 (Q-471) --
        // on a machine installed already Setup says what it found, the
        // machine, the version installed and its pools; offers first the
        // update that keeps the data, says it is not made yet and what to
        // do instead; and names a new installation as a second choice, what
        // it erases, confirmed by the machine's name alone. Technique:
        // example, the lines said read back. Oracle: the rulings' words --
        // the machine, the version, the pool by name and size, the update
        // first, `atomos publish`, the medium out, the name typed.
        use atomos_installer::installation::FrontEnd as _;
        let (output, kept) = atomos_output::Output::kept(false);
        let said = AtItsStop::new(String::new());
        let asked = std::cell::RefCell::new(Vec::new());
        let ask = |question: &str, word: &str| {
            asked
                .borrow_mut()
                .push((question.to_owned(), word.to_owned()));
            Ok(false)
        };
        let mut setup = front(&output, &said, &ask);
        let refused = setup
            .confirmed(
                "box",
                &[
                    target(atomos_installer::contents::Holds::Nothing),
                    target(installed_for("box", Some("box"))),
                ],
            )
            .expect_err("Enter alone");
        let lines: Vec<String> = kept
            .status()
            .lines()
            .map(|line| line.trim_start_matches("note: ").to_owned())
            .collect();
        let disk = "/dev/sdb (QEMU HARDDISK, 24.0 GiB, serial S1), the disk S1 of the pool data, \
                    which holds the atomos installation of box (version 20261229t1000z; a pool's \
                    member of 1.0\u{a0}GB, no pool made on it)";
        assert_eq!(
            lines,
            [
                format!("atomos Setup found box installed: {disk}"),
                "The update that keeps box's data and brings it version 20261230t0800z comes \
                 first, and atomos Setup does not make it yet, so nothing has been written: to \
                 keep box's data, take this medium out and start box from its disks; `atomos \
                 publish` brings it this version where box runs a receiver of versions"
                    .to_owned(),
                "Installing box anew instead erases everything on these disks:".to_owned(),
                disk.to_owned(),
            ]
        );
        let asked = asked.into_inner();
        assert_eq!(asked.len(), 1, "{asked:?}");
        let (question, word) = &asked[0];
        assert_eq!(word, "box");
        assert!(
            question.starts_with(
                "Installing box anew erases everything on /dev/sdb; anything but its name, or \
                 Enter alone, writes nothing. atomos Setup waits 30 minutes for it, until "
            ) && question
                .ends_with(" UTC by this machine's clock; unanswered, nothing is written."),
            "{question}"
        );
        assert!(
            atomos_error::said(&refused).contains("it was not typed"),
            "{}",
            atomos_error::said(&refused)
        );
    }

    #[test]
    fn anything_else_a_disk_holds_is_named_and_erased_only_by_the_name_found_or_its_serial() {
        // Requirement: realuse-r4-1, the coordinator's ruling 3 and his
        // ruling of the evening -- another machine's installation, one
        // whose settings name no machine, and another system's partitions
        // are each said with what they hold, and erased only by the name of
        // the machine found on the disk typed out, or the disk's serial
        // where none can be read -- never by the name of the machine
        // installed; blank disks are asked nothing. Technique: partition of
        // what the disks hold, the answer typed. Oracle: the lines said, the
        // question's word, and what is said once it is erased.
        use atomos_installer::contents::Holds;
        use atomos_installer::installation::FrontEnd as _;
        let said = AtItsStop::new(String::new());
        for (holds, word) in [
            (installed_for("other", Some("other")), "other"),
            (installed_for("desk01", None), "S1"),
            (Holds::Partitions, "S1"),
        ] {
            let (output, _kept) = atomos_output::Output::kept(false);
            let habit = typing("box");
            front(&output, &said, &habit)
                .confirmed("box", &[target(holds.clone())])
                .expect_err("the name installed is not the disk's word");
            let (output, kept) = atomos_output::Output::kept(false);
            let typed = typing(word);
            let mut setup = front(&output, &said, &typed);
            setup
                .confirmed("box", &[target(holds.clone())])
                .expect("confirmed");
            let status = kept.status();
            let lines: Vec<&str> = status
                .lines()
                .map(|line| line.trim_start_matches("note: "))
                .collect();
            let disk = format!(
                "/dev/sdb (QEMU HARDDISK, 24.0 GiB, serial S1), the disk S1 of the pool data, \
                 which {holds}"
            );
            assert_eq!(
                lines,
                [
                    "Installing box erases everything on these disks, which hold data:",
                    &disk,
                    "box is installed anew: everything on /dev/sdb is erased",
                    &format!("atomos Setup erases {disk}"),
                ],
                "{holds:?}"
            );
        }
        // Blank disks: nobody is asked, and each is named.
        let (output, kept) = atomos_output::Output::kept(false);
        // Asked, nobody would refuse it: blank disks go on unasked.
        let mut setup = front(&output, &said, &nobody);
        setup
            .confirmed("box", &[target(Holds::Nothing)])
            .expect("blank");
        assert_eq!(
            kept.status().trim_end(),
            "note: atomos Setup erases /dev/sdb (QEMU HARDDISK, 24.0 GiB, serial S1), the \
             disk S1 of the pool data, which holds no partition table"
        );
        // A console that cannot be read is said as it is, nothing written.
        let unreadable = |_: &str, _: &str| -> Result<bool, atomos_tui::Error> {
            Err(atomos_tui::Error::NotText("the confirmation".to_owned()))
        };
        let (output, _kept) = atomos_output::Output::kept(false);
        let mut setup = front(&output, &said, &unreadable);
        let refused = setup
            .confirmed("box", &[target(Holds::Partitions)])
            .expect_err("unread");
        assert_eq!(
            atomos_error::said(&refused),
            "the confirmation is not UTF-8 text"
        );
    }

    #[test]
    fn a_question_says_how_long_it_waits_and_until_when_and_unanswered_writes_nothing() {
        // Requirement: the coordinator's ruling of 2026-12-30 on the
        // independent review of realuse-r4-1, decision 2 -- the question
        // says at once, on the console and in the journal, what it waits
        // for and until when, and ends unanswered after its time with
        // nothing written, saying so. Technique: example -- clock times at
        // the start of the epoch, past a day and before it; the console's
        // every answer that is no word. Oracle: the clock's arithmetic, and
        // the catalogue's words.
        use atomos_installer::installation::FrontEnd as _;
        let epoch = std::time::UNIX_EPOCH;
        let at = |seconds: u64| epoch + std::time::Duration::from_secs(seconds);
        assert_eq!(
            super::waiting(at(3 * 3600 + 15 * 60)),
            "atomos Setup waits 30 minutes for it, until 03:45 UTC by this machine's clock; \
             unanswered, nothing is written."
        );
        assert!(super::waiting(at(86_400 + 23 * 3600 + 50 * 60)).contains("until 00:20 UTC"));
        assert!(
            super::waiting(epoch - std::time::Duration::from_hours(2)).contains("until 00:00 UTC")
        );
        let said = AtItsStop::new(String::new());
        for (answered, why) in [
            (
                atomos_tui::Error::Unanswered {
                    what: "the erasure".to_owned(),
                    within: atomos_installer::erasure::ANSWERED_WITHIN,
                },
                "nobody answered within 30 minutes",
            ),
            (
                atomos_tui::Error::Unattended("the erasure".to_owned()),
                "there is no terminal or console to ask on",
            ),
        ] {
            let answered = std::cell::RefCell::new(Some(answered));
            let ask = |_: &str, _: &str| -> Result<bool, atomos_tui::Error> {
                Err(answered.borrow_mut().take().expect("asked once"))
            };
            let (output, _kept) = atomos_output::Output::kept(false);
            let refused = front(&output, &said, &ask)
                .confirmed(
                    "box",
                    &[target(atomos_installer::contents::Holds::Partitions)],
                )
                .expect_err("unanswered");
            assert_eq!(
                atomos_error::said(&refused),
                format!(
                    "nothing has been written: installing box anew erases everything on \
                     /dev/sdb, which only S1 typed out confirms, and {why} \
                     (`erasure-unconfirmed`)"
                )
            );
        }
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
        // disks it was erasing, and that the machine is not taken as
        // installed. Technique: state-transition, the front end's moments
        // in the installation's order -- an erasure not confirmed, the
        // disks confirmed, and where they are laid out asked, the last
        // moment before the first write. Oracle: that order
        // (`atomos_installer::installation::installed`).
        use atomos_installer::contents::Holds;
        use atomos_installer::installation::FrontEnd as _;
        let output = atomos_output::Output::new(false);
        let said = AtItsStop::new(super::at_its_stop(super::Reached::Reading));
        let mut setup = front(&output, &said, &nobody);
        let before = "atomos Setup was stopped before it wrote anything: no disk has been written";
        assert_eq!(said.said(), before);
        setup
            .confirmed("box", &[target(installed_for("other", Some("other")))])
            .expect_err("nobody to confirm it");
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
    fn a_disk_a_stop_cut_short_is_not_taken_as_installed_and_its_next_start_asks_to_erase_it() {
        // Requirement: roadmap M8.50 (the setupconsent review, finding 2)
        // and realuse-r4-1 -- a stop while Setup writes leaves a disk as a
        // power cut would and the machine not marked installed; its next
        // start treats the disk by the rule it has for every disk: its
        // table at its front, which the writer writes first, is not enough
        // to make it this machine's installation (the independent review,
        // finding 1) -- what lies cut short behind it is anything else a
        // disk holds, erased again only once its serial is typed out.
        // Technique: scenario -- what Setup writes
        // onto a disk, cut short within its ESP as a stop leaves it, then
        // Setup started again. Oracle: the writer's order, front to back
        // (`atomos_installer::device`), the mark the restart's condition
        // names, and the disk's table and ESP read back.
        use std::io::Read as _;
        let directory = tempfile::tempdir().expect("a directory");
        let settings = "hostname: box\nboot: [S1]\npools:\n  - pool: data\n    disks: [S1]\n";
        let (_laid, named) = started(
            directory.path(),
            &format!(
                "machine box\nnaming itself\n{HARDWARE}boot 1\npool data 1 67108864 internal\n"
            ),
            settings,
        );
        let root = directory.path().join("root");
        let said = AtItsStop::new(String::new());
        // What Setup writes, whole, and what a stop says once it has.
        let whole = &named["S1"];
        assert!(matches!(
            run_saying(&root, &named, (&said, &nobody)),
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
        let sector = atomos_boot_disk::sector::Size::Bytes512;
        let mut front = vec![0; atomos_boot_disk::gpt::front_bytes(sector)];
        std::fs::File::open(whole)
            .and_then(|mut file| file.read_exact(&mut front))
            .expect("its front");
        let table = atomos_boot_disk::gpt::read(&front, sector).expect("its table");
        let esp = table
            .held()
            .into_iter()
            .find(|partition| partition.kind == atomos_boot_disk::gpt::Kind::EfiSystem.guid())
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
        // Read as the next start reads it: its table this machine's, and
        // the rest of an installation not there to read -- no installation
        // of this machine's, nor of any other's.
        let signers = atomos_image::admission::signers(&root).expect("the project's");
        let holds = atomos_installer::contents::read(
            &std::fs::File::open(&cut_short).expect("opened"),
            sector,
            24 << 30,
            Some(&signers),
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
        assert!(!holds.of_this("box", "S1"));
        assert!(!holds.of_this("gw", "S1"));
        // Started into Setup again: nothing written until its serial is
        // typed -- the machine's name a habit types is not its word -- then
        // installed again, whole.
        let again = BTreeMap::from([("S1".to_owned(), cut_short.clone())]);
        assert!(matches!(
            run(&root, &again),
            Err(Error::Installer(atomos_installer::Error::FrontEnd(_)))
        ));
        assert!(matches!(
            run_answered(&root, &again, &typing("box")),
            Err(Error::Installer(atomos_installer::Error::FrontEnd(_)))
        ));
        assert!(matches!(
            run_answered(&root, &again, &typing("S1")),
            Err(Error::NotFirst(_))
        ));
        let (id, kept) = on_the_esp(&cut_short);
        assert_ne!(id, first, "a new installation draws a new ID");
        assert_eq!(kept, settings.as_bytes());
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// realuse-r4-1: for any machine chosen, any disks its settings
        /// name, each holding what it may, and anything typed or nothing,
        /// Setup goes on exactly where every disk is blank or the word of
        /// each disk that holds anything was typed -- the chosen machine's
        /// name on its own installation, the name another's names, the
        /// disk's serial where none -- and asks exactly where a disk holds
        /// anything. Oracle: the coordinator's rulings, the word drawn here
        /// from what the strategy laid, not from the model's reading.
        #[test]
        fn setup_writes_over_what_a_disk_holds_exactly_where_each_disk_s_word_was_typed(
            chosen in proptest::sample::select(vec!["box", "gw"]),
            typed in proptest::option::of(
                proptest::sample::select(vec!["box", "gw", "desk01", "S1", ""])
            ),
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
            let asked = std::cell::Cell::new(false);
            let ask = |_: &str, word: &str| {
                asked.set(true);
                Ok(typed.is_some_and(|typed| typed == word))
            };
            let mut setup = front(&output, &said, &ask);
            let targets: Vec<_> = held.iter().map(|(holds, _)| target(holds.clone())).collect();
            let blank = held
                .iter()
                .all(|(holds, _)| *holds == atomos_installer::contents::Holds::Nothing);
            // Each disk's word, by what was laid: the serial is `S1`.
            let words: Vec<&str> = held
                .iter()
                .filter_map(|(holds, owner)| match (holds, owner) {
                    (atomos_installer::contents::Holds::Nothing, _) => None,
                    (atomos_installer::contents::Holds::Atomos { machine, .. }, Some(owner)) => {
                        // Whole, as laid: the chosen machine's own where its
                        // table was written for it and its settings name it
                        // or none.
                        let own = *owner == chosen
                            && machine.as_deref().is_none_or(|named| named == chosen);
                        Some(if own {
                            chosen
                        } else {
                            // Another's: the name it names, never the one
                            // chosen, else the serial.
                            machine
                                .as_deref()
                                .filter(|named| *named != chosen)
                                .unwrap_or("S1")
                        })
                    }
                    _ => Some("S1"),
                })
                .collect();
            proptest::prop_assert_eq!(
                setup.confirmed(chosen, &targets).is_ok(),
                blank || words.iter().all(|word| typed == Some(*word))
            );
            proptest::prop_assert_eq!(asked.get(), !blank);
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
            .join(atomos_uefi_identifiers::Variable::LOADER_ENTRY_ONE_SHOT.file_name());
        let settings = atomos_settings::Settings::read("hostname: box\n").expect("settings");
        let whose = atomos_installer::install::Destination::This;
        let output = atomos_output::Output::new(false);
        let said = AtItsStop::new(String::new());
        let mut setup = super::Setup::new(
            Variables::at(directory.path()),
            (
                "atomos_20261223t0900z-setup.conf".to_owned(),
                "20261223t0900z".to_owned(),
            ),
            (&output, &said, &nobody),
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
            "atomos_20261223t0900z-setup.conf\0"
                .encode_utf16()
                .flat_map(u16::to_le_bytes),
        );
        expected.extend([7, 0, 0, 0]);
        assert_eq!(std::fs::read(&one_shot).expect("written"), expected);
        let mut nowhere = super::Setup::new(
            Variables::at(directory.path().join("nothing")),
            (
                "atomos_20261223t0900z-setup.conf".to_owned(),
                "20261223t0900z".to_owned(),
            ),
            (&output, &said, &nobody),
        );
        let said = atomos_error::said(&nowhere.waiting(&["S1"]).expect_err("no variables"));
        assert!(
            said.starts_with("naming atomos Setup the next start: making "),
            "{said}"
        );
        // Where somebody chose the next start before, it is left to them,
        // and a stop while Setup waits says nothing of it.
        std::fs::write(&one_shot, b"theirs").expect("chosen before");
        let theirs = AtItsStop::new("before".to_owned());
        let mut left = super::Setup::new(
            Variables::at(directory.path()),
            (
                "atomos_20261223t0900z-setup.conf".to_owned(),
                "20261223t0900z".to_owned(),
            ),
            (&output, &theirs, &nobody),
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
