// SPDX-License-Identifier: Apache-2.0

//! The running machine as the updater finds it: what the build told it, the
//! version it runs and the root hash it was started with, the slot it runs
//! in and the free one -- each read from where systemd, the kernel, udev
//! and `atomos-init` put it, under a root that is `/` on a machine and a
//! test's directory in a test.
//!
//! The slot it runs in is the one whose partitions the verified root reads,
//! and the root hash it was started with the one the verified root's
//! identifier names: the kernel shows the device-mapper's device
//! `atomos-init` made, [`VERIFIED_ROOT`], its identifier and the partitions
//! beneath it under `/sys/class/block` -- what the kernel itself holds, read
//! without `/run`, of which the writer's unit sees no socket (decision
//! 0067). The two slots are named by where they lie on the disk, A then B
//! ([`SlotName`]), and so are their partitions, once and for good
//! ([`disk::SLOT_NAMES`]): udev links each slot's partitions by its name
//! under [`LINKS`], as [`Machine::linked`] -- which reads the disk's table,
//! as udev may -- says. The writer reads only the links: its unit is
//! started under a slot's name, one instance a slot, and allowed to open
//! that slot's two partitions and no other device -- the disk's table
//! least of all, which no update changes.
//!
//! An installed machine that does not run -- read from its disk by atomos
//! Setup started from the machine's installer stick, which brings it a
//! version (Q-471) -- is the same machine to the writer: the image in the
//! slot its ESP marks good is mounted where its files are read, as a
//! running machine's root is, and what the kernel, udev and the units
//! before a pass leave of a running machine is read from its disk and its
//! TPM instead ([`crate::installed`]).

use std::io::Write as _;
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};

use atomos_image::disk::{self, Slot};
use atomos_image::gpt;
use atomos_image::sector;
use atomos_ledger::anchor::{Anchor, Reading};
use atomos_syscall_process::replacement::{Attributes, Existing, replace};
use atomos_uefi_identifiers::Variable;
use atomos_uefi_variables::Variables;
use atomos_vault::administrator::{Administrator, Day, PublicKey};

use crate::floor::{Lost, Proven};
use crate::settings::Settings;

/// The name the device-mapper gives the verified root, as `atomos-init`
/// makes it (`atomos_init::verity::NAME`).
pub const VERIFIED_ROOT: &str = "root";

/// Where the kernel lists its block devices.
pub(crate) const BLOCK: &str = "sys/class/block";

/// Where the ESP the machine started from is mounted (decision 0061).
pub const ESP: &str = "efi";

/// Where a reason to start the machine again is left, under the root
/// (`atomos_config::schema::update::RESTART`): the runtime directory of the
/// units that decide it, which the unit that starts the machine again is
/// started on where it holds one -- a condition of systemd's own, as a
/// decision of a command of a unit that starts the machine again would end
/// it in success, and start the machine again whatever it decided.
pub const RESTART: &str = "run/atomos-update-restart";

/// Where the unit that waits for the moment the machine starts again
/// (`atomos-update-restart.service`, M9.63) marks that it waits, under the
/// root: the one file of its own runtime directory
/// (`atomos_config::schema::update::WAITING`), written by its program as
/// it begins and removed with the directory by systemd at each of the
/// unit's ends -- a failure, a kill, a start refused before the program
/// ran -- so that it is there only while a wait runs. What the report
/// reads ([`Machine::waited_for`]): a version written whose restart
/// nothing waits for is said so (the coordinator's choice A of
/// 2027-01-01).
pub const WAITING: &str = "run/atomos-update-waiting/waiting";

/// The lock one publication at a time is carried under, under the root
/// (decision 0098, amended 2026-12-26): the one file of the receiver's
/// runtime directory (`atomos_config::schema::update::RECEIVING`), which
/// every instance of it shares and none removes. The receiver that holds
/// it writes the name of the administrator whose publication it carries
/// in it, and empties it as it lets it go ([`crate::receive`]).
pub const PUBLICATION: &str = "run/atomos-update-receiving/publication";

/// A reason to start the machine again ([`Machine::restart_for`]), each a
/// file of [`RESTART`] of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Restart {
    /// A push's writer wrote a version: the machine starts it, on trial
    /// (decision 0098) -- on a server of a cluster once its restart is
    /// admitted, only while the other voters keep the quorum without it
    /// (roadmap M5.244).
    Written,
    /// A push's writer wrote a version on a server of a cluster, and the
    /// administrator risked the cluster's quorum (`atomos publish
    /// --risk-quorum`): the machine starts it without asking.
    Risked,
    /// The version that runs is on trial, its boot did not complete, and a
    /// version keeps a try (decision 0067).
    Trial,
}

impl Restart {
    /// Every reason, in the order [`Machine::restarts`] lists them.
    pub const ALL: [Self; 3] = [Self::Written, Self::Risked, Self::Trial];

    /// Its file in [`RESTART`].
    #[must_use]
    pub const fn file(self) -> &'static str {
        match self {
            Self::Written => "written",
            Self::Risked => "risked",
            Self::Trial => "trial",
        }
    }
}

/// A version written and not yet run, and when it must be running: what
/// the reason to start the machine again into it says ([`Machine::waiting`],
/// M9.63).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Waiting {
    /// The version.
    pub version: String,
    /// Its deadline, as its manifest signs it: none for a version not
    /// marked security-critical.
    pub deadline: Option<crate::deadline::Deadline>,
}

/// Where udev links each slot's partitions of the disk the machine started
/// from: `a`, `a-verity`, `b` and `b-verity`.
pub const LINKS: &str = "/dev/disk/atomos";

/// The clocks as the brake reads them, and what is known of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sensing {
    /// The reading now.
    pub now: atomos_brake::clock::Reading,
    /// Whether the TPM said its clock was saved: a clock gone back a
    /// little after a shutdown it was not told of is no reset where it is
    /// not ([`atomos_brake::clock::went_back`]).
    pub safe: bool,
    /// Why the boot's identifier and the TPM's clock are not known, where
    /// they are not.
    pub unsensed: Option<String>,
}

atomos_error::error! {
    /// What the updater could not find out about the machine.
    #[derive(Debug)]
    pub enum Error {
        /// The firmware's variables could not be listed, or one of them read.
        #[error(transparent)]
        Variables(#[from] atomos_uefi_variables::Error),
        /// A file it reads could not be read.
        #[error("reading {}", path.display())]
        Read {
            /// Which.
            path: PathBuf,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
        /// The record of the machine's hardware does not read.
        #[error("{} is no record of the machine's hardware", path.display())]
        Hardware {
            /// The record.
            path: PathBuf,
            /// Why.
            #[source]
            source: atomos_hardware::inventory::Error,
        },
        /// The machine's hardware could not be read where it can be seen.
        #[error("the machine's hardware")]
        Unread(#[from] atomos_hardware::inventory::Unread),
        /// The update's settings do not read.
        #[error("the update's settings")]
        Settings(#[from] crate::settings::Error),
        /// The floor the image carries does not read.
        #[error("{} is no floor of the machine's", path.display())]
        HardwareFloor {
            /// The floor's file.
            path: PathBuf,
            /// Why.
            #[source]
            source: atomos_hardware::requirements::Error,
        },
        /// The administrators do not read.
        #[error("the administrators the image carries")]
        Administrators(#[from] crate::administrators::Error),
        /// No version said.
        #[error(
            "/{} says no IMAGE_VERSION written as a version is: the image this machine runs says \
             no version, and no version is taken without one (decision 0078)",
            crate::release::FILE
        )]
        Unversioned,
        /// The certificates the image names as its project's, which a version
        /// is admitted by (roadmap M8.51), not read.
        #[error(transparent)]
        Signers(#[from] atomos_image::admission::Unread),
        /// No image named.
        #[error(
            "/usr/lib/os-release says no IMAGE_ID: this machine was not started from an atomos \
             image, whose own os-release names it"
        )]
        Unnamed,
        /// The identifier the kernel shows of the verified root names no root
        /// hash.
        #[error(
            "{} names no root hash as atomos-init makes the verified root: what the system was \
             verified against is not known, so no version it runs is proven, and an update is \
             written only beside a system that is",
            path.display()
        )]
        Unrooted {
            /// Where the kernel shows it.
            path: PathBuf,
            /// Why.
            #[source]
            source: atomos_init::verity::identifier::Error,
        },
        /// A reason of a version written whose lines are no version and
        /// deadline ([`Machine::waiting`]).
        #[error("{} does not say a version written and its deadline", path.display())]
        Waiting {
            /// The reason's file.
            path: PathBuf,
            /// Why.
            #[source]
            source: atomos_setting_lines::Error,
        },
        /// A reason of a version written that says a value of no form.
        #[error("line {line} of {} says no {setting}", path.display())]
        Unwaited {
            /// The reason's file.
            path: PathBuf,
            /// Its number, from one.
            line: usize,
            /// The setting: `version` or `deadline`.
            setting: &'static str,
        },
        /// A file it records could not be written.
        #[error("writing {}", path.display())]
        Write {
            /// Which.
            path: PathBuf,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
        /// The record of the last version marked good, as the TPM
        /// keeps it, was not read, or is another program's index: neither read
        /// as a record nor written.
        #[error(
            "the record of the last version marked good, as atomos-update-floor.service \
             read it from this machine's TPM into {}, is not known: {said}",
            atomos_image::floor::DIRECTORY
        )]
        Unrecorded {
            /// Why, as the unit said it.
            said: String,
        },
        /// The velocity brake's limits the image carries do not read.
        #[error(
            "the velocity brake's limits the image carries, {}",
            atomos_brake::limits::IN_IMAGE
        )]
        Limits(#[from] atomos_brake::limits::Error),
        /// The entries the image carries, which keep its workloads' data, do
        /// not read.
        #[error(
            "the entries the image carries, which keep its workloads' data, {}",
            atomos_brake::kept::IN_IMAGE
        )]
        Entries(#[from] atomos_brake::kept::Error),
        /// What the brake's clock unit left of the velocity brake's ledger
        /// anchor is no reading of it: the TPM refused, or what is there is not
        /// the unit's.
        #[error(
            "the velocity brake's ledger anchor in the TPM, as the brake's clock unit read it into \
             {}",
            atomos_brake::clock::ANCHOR
        )]
        Anchor(#[source] crate::kept::Unleft),
        /// The firmware's variable that names the file the boot's try is
        /// counted in names none.
        #[error(
            "{} names no file the boot loader counts this boot's try in",
            path.display()
        )]
        Uncounted {
            /// The variable.
            path: PathBuf,
        },
        /// Not started from a slot of a disk the kernel knows.
        #[error("{why}: the machine runs from no slot an update could leave alone")]
        Slotless {
            /// What was found instead.
            why: String,
        },
        /// The minimum version the TPM holds could not be read, or is not the
        /// counter's.
        #[error(
            "the minimum version this machine's TPM holds, as atomos-update-floor.service read it \
             into {}, is not known: {said}",
            atomos_image::floor::DIRECTORY
        )]
        Floor {
            /// Why, as the unit said it.
            said: String,
        },
        /// The minimum version the TPM holds was not read.
        #[error(
            "the minimum version this machine's TPM holds was not read: atomos-update-floor.service \
             left nothing readable at {} -- the unit has not run, or what is there is not its -- \
             and nothing is judged without it",
            path.display()
        )]
        Unfloored {
            /// What was not there.
            path: PathBuf,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
        /// What was read of an installed machine that does not run, before
        /// the writer was asked, did not read ([`crate::installed`]).
        #[error("{what}, as atomos Setup read it of the installed machine, is not known: {said}")]
        Installed {
            /// What was read.
            what: &'static str,
            /// Why it did not read, as said then.
            said: String,
        },
        /// A disk whose table atomos does not edit.
        #[error("the table of {}", disk.display())]
        Table {
            /// The disk.
            disk: PathBuf,
            /// What is wrong with it.
            #[source]
            source: gpt::Malformed,
        },
    }
}

/// One of the two slots, by where it lies on the disk: A first, then B.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotName {
    /// The first.
    A,
    /// The second.
    B,
}

impl SlotName {
    /// Both, in the order they lie on the disk.
    pub const ALL: [Self; 2] = [Self::A, Self::B];

    /// The word it is named by: an instance of the writer's unit, and its
    /// system partition's link under [`LINKS`].
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::A => "a",
            Self::B => "b",
        }
    }

    /// The links of its system partition and its verity partition, by
    /// their names under [`LINKS`].
    #[must_use]
    pub fn links(self) -> [String; 2] {
        [self.word().to_owned(), format!("{}-verity", self.word())]
    }

    /// The slot `word` names.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|slot| slot.word() == word)
    }

    /// The other slot.
    #[must_use]
    pub const fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }

    /// Where it is in [`SlotName::ALL`]: 0 for A, 1 for B.
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::A => 0,
            Self::B => 1,
        }
    }
}

impl std::fmt::Display for SlotName {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.word())
    }
}

/// The machine, its image's files under `root`.
#[derive(Debug, Clone)]
pub struct Machine {
    root: PathBuf,
    state: State,
}

/// Where what the writer reads of a machine besides its image's files is
/// had.
#[derive(Debug, Clone)]
enum State {
    /// The machine runs: under the root, where systemd, the kernel, udev,
    /// `atomos-init` and the units before a pass put it.
    Running,
    /// The machine is installed and does not run: read from its disk and
    /// its TPM ([`crate::installed`]).
    Installed(Box<crate::installed::Installed>),
}

/// The disk the machine started from, and its two slots, as its table
/// says: what udev links the slots' partitions by.
#[derive(Debug, Clone)]
pub struct Disk {
    /// The disk's device.
    pub device: PathBuf,
    /// Its table, as read.
    pub table: gpt::Found,
    /// Its two slots, A then B.
    pub slots: [Slot; 2],
}

impl Machine {
    /// The machine under `root`: `/`, or a test's directory.
    #[must_use]
    pub fn under(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
            state: State::Running,
        }
    }

    /// The installed machine `installed`, which does not run: its image's
    /// files under [`crate::installed::Installed::root`], the rest as it
    /// was read from its disk and its TPM.
    #[must_use]
    pub fn installed(installed: crate::installed::Installed) -> Self {
        Self {
            root: installed.root.clone(),
            state: State::Installed(Box::new(installed)),
        }
    }

    /// Where its ESP is mounted: [`ESP`] under the root of a machine that
    /// runs, where `atomos-init` mounted it.
    #[must_use]
    pub fn esp(&self) -> PathBuf {
        match &self.state {
            State::Running => self.path(ESP),
            State::Installed(installed) => installed.esp.clone(),
        }
    }

    /// Where the system partition and the verity partition of `slot` are:
    /// the links udev made of a machine that runs ([`Machine::link`]), the
    /// partitions of an installed one's disk as its table numbers them.
    #[must_use]
    pub fn partitions(&self, slot: SlotName) -> [PathBuf; 2] {
        match &self.state {
            State::Running => slot.links().map(|link| self.link(&link)),
            State::Installed(installed) => installed.slots[slot.index()].clone(),
        }
    }

    /// `relative` under the root.
    #[must_use]
    pub fn path(&self, relative: &str) -> PathBuf {
        self.root.join(relative)
    }

    /// The firmware's variables: where efivarfs has them under the root of
    /// a machine that runs; those of the firmware the system reading an
    /// installed one runs on -- the machine's own.
    #[must_use]
    pub fn variables(&self) -> Variables {
        match &self.state {
            State::Running => Variables::under(&self.root),
            State::Installed(installed) => Variables::at(installed.efivars.clone()),
        }
    }

    /// The text of `relative`.
    fn text(&self, relative: &str) -> Result<String, Error> {
        let path = self.path(relative);
        std::fs::read_to_string(&path).map_err(|source| Error::Read { path, source })
    }

    /// The certificates of the keys the running image names as its
    /// project's ([`atomos_image::admission::SIGNERS`]), each believed: what
    /// a UKI is admitted to be written by (roadmap M8.51), read from the
    /// root dm-verity verifies, never from beside the UKI.
    ///
    /// # Errors
    ///
    /// [`Error::Signers`].
    pub fn signers(&self) -> Result<atomos_image::signed_data::Vouching, Error> {
        Ok(atomos_image::admission::signers(&self.root)?)
    }

    /// The floor the image carries ([`atomos_hardware::requirements::FLOOR_IN_IMAGE`]):
    /// the least its configuration alone holds the machine to, the floor at
    /// both levels, after the header of `#` lines every file atomos writes
    /// carries.
    ///
    /// # Errors
    ///
    /// [`Error::Read`], or [`Error::HardwareFloor`] for a file that does not read.
    pub fn hardware_floor(&self) -> Result<atomos_hardware::requirements::Requirements, Error> {
        let relative = atomos_hardware::requirements::FLOOR_IN_IMAGE.trim_start_matches('/');
        // The header every file atomos writes carries, `#` lines, before
        // the two lines.
        let text: String = self
            .text(relative)?
            .split_inclusive('\n')
            .filter(|line| !line.starts_with('#'))
            .collect();
        atomos_hardware::requirements::read(&text).map_err(|source| Error::HardwareFloor {
            path: self.path(relative),
            source,
        })
    }

    /// The bytes of the file at `place`, a path of the machine's, under the
    /// root.
    fn bytes(&self, place: &str) -> Result<Vec<u8>, Error> {
        let path = self.path(place.trim_start_matches('/'));
        std::fs::read(&path).map_err(|source| Error::Read { path, source })
    }

    /// The hardware the machine has, as `atomos-update hardware` recorded it
    /// last ([`atomos_hardware::inventory::RECORDED`]): a directory of its
    /// unit's, which the writer -- confined from the processor's flags and
    /// the machine's network interfaces -- is shown read-only (the owner's
    /// decision of 2026-12-16).
    ///
    /// # Errors
    ///
    /// [`Error::Read`], or [`Error::Hardware`] for a record that does not
    /// read: a machine whose hardware is not known is held to no version.
    pub fn hardware(&self) -> Result<atomos_hardware::inventory::Inventory, Error> {
        if let State::Installed(installed) = &self.state {
            return installed.hardware.clone().map_err(|said| Error::Installed {
                what: "the machine's hardware",
                said,
            });
        }
        let path = self
            .recorded_hardware()
            .join(atomos_hardware::inventory::RECORD);
        let text = std::fs::read_to_string(&path).map_err(|source| Error::Read {
            path: path.clone(),
            source,
        })?;
        atomos_hardware::inventory::read(&text).map_err(|source| Error::Hardware { path, source })
    }

    /// The hardware the machine has, read from what its kernel says under
    /// the root, its command line at `command_line` (`None` where nothing
    /// handed it), and what its processor answers, `processor`, and recorded in
    /// [`atomos_hardware::inventory::RECORDED`] for the writer: the last
    /// record taken away first, so that a reading that fails leaves none --
    /// never one of an earlier reading the machine no longer matches -- and
    /// the new one put in place whole, by a rename.
    ///
    /// # Errors
    ///
    /// [`Error::Write`] where the last record cannot be taken away,
    /// [`Error::Unread`] for hardware that could not be read, or
    /// [`Error::Write`].
    pub fn record_hardware(
        &self,
        command_line: Option<&Path>,
        processor: &atomos_hardware::cpuid::Processor,
    ) -> Result<atomos_hardware::inventory::Inventory, Error> {
        let at = self
            .recorded_hardware()
            .join(atomos_hardware::inventory::RECORD);
        match std::fs::remove_file(&at) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                return Err(Error::Write {
                    path: at,
                    source: error,
                });
            }
            _ => {}
        }
        let read = atomos_hardware::inventory::Inventory::of(&self.root, command_line, processor)?;
        let lines = read.lines();
        replace(
            &at,
            Attributes::mode(0o644),
            Existing::Replaced,
            |mut file| file.write_all(lines.as_bytes()),
        )
        .map_err(|source| Error::Write { path: at, source })?;
        Ok(read)
    }

    /// Where the machine's hardware is recorded, under the root.
    fn recorded_hardware(&self) -> PathBuf {
        self.path(atomos_hardware::inventory::RECORDED.trim_start_matches('/'))
    }

    /// What the build told the updater.
    ///
    /// # Errors
    ///
    /// [`Error::Read`] or [`Error::Settings`].
    pub fn settings(&self) -> Result<Settings, Error> {
        Ok(crate::settings::read(&self.bytes(crate::settings::FILE)?)?)
    }

    /// The administrators the image carries.
    ///
    /// # Errors
    ///
    /// [`Error::Read`] or [`Error::Administrators`].
    pub fn administrators(&self) -> Result<Vec<Administrator>, Error> {
        Ok(crate::administrators::read(
            &self.text(crate::administrators::FILE)?,
        )?)
    }

    /// The public half of the project's recovery key the image carries
    /// ([`crate::administrators::RECOVERY`]): none where the project has
    /// none.
    ///
    /// # Errors
    ///
    /// [`Error::Read`] or [`Error::Administrators`].
    pub fn recovery(&self) -> Result<Option<PublicKey>, Error> {
        let path = self.path(crate::administrators::RECOVERY);
        match std::fs::read_to_string(&path) {
            Ok(text) => Ok(Some(crate::administrators::recovery(&text)?)),
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(Error::Read { path, source }),
        }
    }

    /// What the image carries that decides whom the machine trusts and how
    /// it brakes ([`crate::manifest::Declared`]): its administrators, the
    /// recovery key, the velocity brake's limits
    /// ([`atomos_brake::limits::IN_IMAGE`]) and the entries it keeps its
    /// workloads' data in ([`atomos_brake::kept::IN_IMAGE`]) -- what a
    /// publish's acts are counted from and held to (decision 0097).
    ///
    /// # Errors
    ///
    /// [`Error::Read`], [`Error::Administrators`], [`Error::Limits`] or
    /// [`Error::Entries`].
    pub fn declared(&self) -> Result<crate::manifest::Declared, Error> {
        let limits = self.bytes(atomos_brake::limits::IN_IMAGE)?;
        let entries = self.text(atomos_brake::kept::IN_IMAGE.trim_start_matches('/'))?;
        Ok(crate::manifest::Declared {
            administrators: self.administrators()?,
            recovery: self.recovery()?,
            limits: atomos_brake::limits::Limits::read(&limits)?,
            entries: atomos_brake::kept::Kept::read(&entries)?,
        })
    }

    /// The clocks now, as the brake reads them
    /// ([`atomos_brake::clock::Reading`]): the wall clock and the boot's
    /// monotonic clock, in milliseconds, and whether the time service says
    /// the clock is set, as the program read them (`clocks`), and what the
    /// brake's clock unit read of the boot and the TPM's clock
    /// ([`atomos_brake::clock::SENSED`]) -- with whether the TPM said its
    /// clock was safe -- none where it left nothing that reads, and why,
    /// said.
    #[must_use]
    pub fn reading(&self, clocks: crate::braked::Clocks) -> Sensing {
        if let State::Installed(installed) = &self.state {
            return sensing(clocks, installed.sensed.clone());
        }
        let path = self.path(atomos_brake::clock::SENSED.trim_start_matches('/'));
        let sensed = std::fs::read_to_string(&path)
            .map_err(|source| {
                atomos_error::said(&Error::Read {
                    path: path.clone(),
                    source,
                })
            })
            .and_then(|text| {
                atomos_brake::clock::read(&text).map_err(|error| atomos_error::said(&error))
            });
        sensing(clocks, sensed)
    }

    /// The image the machine runs, by its configuration's name: the
    /// `IMAGE_ID` the running system's own `os-release` says
    /// ([`crate::release::FILE`]), which the build wrote and dm-verity
    /// verifies, read by the one reader of an `os-release`
    /// ([`atomos_init::slot::field`]).
    ///
    /// # Errors
    ///
    /// [`Error::Read`] or [`Error::Unnamed`].
    pub fn named(&self) -> Result<String, Error> {
        atomos_init::slot::field(&self.text(crate::release::FILE)?, "IMAGE_ID")
            .map(str::to_owned)
            .ok_or(Error::Unnamed)
    }

    /// The version the machine runs: the one its image says in
    /// `/usr/lib/os-release` ([`crate::release`]), which the build wrote and
    /// dm-verity verifies against the root hash of the UKI's signed command
    /// line -- the version the UKI's signed `.osrel` says too -- never the name of a
    /// file on the ESP (decision 0078, amended 2026-12-23).
    ///
    /// # Errors
    ///
    /// [`Error::Read`] or [`Error::Unversioned`].
    pub fn version(&self) -> Result<String, Error> {
        crate::release::Stated::read(&self.text(crate::release::FILE)?)
            .version
            .ok_or(Error::Unversioned)
    }

    /// The file systemd-boot counts this boot's try in, as the firmware's
    /// variable `LoaderBootCountPath` names it
    /// ([`atomos_init::slot::counted_file`]): none where the boot is not
    /// counted -- the variable is not there, among the firmware's variables
    /// that are. The variables not there at all are not read: no boot is
    /// taken for one not counted where nothing could say it is.
    ///
    /// # Errors
    ///
    /// [`Error::Variables`] where the firmware's variables are not there,
    /// or the variable does not read, and [`Error::Uncounted`] where it
    /// names no file.
    pub fn counted(&self) -> Result<Option<atomos_init::slot::CountedFile>, Error> {
        let variables = self.variables();
        let variable = &Variable::LOADER_BOOT_COUNT_PATH;
        variables.names(variable.vendor())?;
        variables
            .read(variable)?
            .map(|counted| {
                atomos_init::slot::counted_file(&counted).ok_or_else(|| Error::Uncounted {
                    path: variables.file(variable),
                })
            })
            .transpose()
    }

    /// Every reason to start the machine again taken away from [`RESTART`]:
    /// what each push's writer does as it first changes the free slot, and
    /// no sooner, so that no reason of the version it overwrites starts the
    /// machine again, and a push refused before leaves a version written
    /// and its restart alone (decision 0067, amended 2026-12-29).
    ///
    /// # Errors
    ///
    /// [`Error::Read`] where the directory does not list, and
    /// [`Error::Write`] where a reason in it could not be taken away.
    pub fn restart_cleared(&self) -> Result<(), Error> {
        let directory = self.path(RESTART);
        let listed = std::fs::read_dir(&directory)
            .and_then(Iterator::collect::<Result<Vec<_>, _>>)
            .map_err(|source| Error::Read {
                path: directory.clone(),
                source,
            })?;
        for entry in listed {
            let path = entry.path();
            std::fs::remove_file(&path).map_err(|source| Error::Write { path, source })?;
        }
        Ok(())
    }

    /// The reason `reason` taken away from [`RESTART`], where one is left:
    /// what the fallback does first, so that its reason a run cut short
    /// left starts the machine again for no later run's success -- and a
    /// version a push wrote, whose restart waits for its moment (M9.63),
    /// keeps its own.
    ///
    /// # Errors
    ///
    /// [`Error::Write`] where it is left and could not be taken away.
    pub fn restart_cleared_of(&self, reason: Restart) -> Result<(), Error> {
        let path = self.path(RESTART).join(reason.file());
        match std::fs::remove_file(&path) {
            Err(source) if source.kind() != std::io::ErrorKind::NotFound => {
                Err(Error::Write { path, source })
            }
            _ => Ok(()),
        }
    }

    /// `reason` to start the machine again left in [`RESTART`], said as
    /// `said`, whole -- a reader finds it whole or not at all (§5d rule
    /// 52): what systemd starts it again for, and for nothing else
    /// (decisions 0067 and 0098) -- a writer's once the unit that left it
    /// ended, the trial's as it is there (roadmap M9.103).
    ///
    /// # Errors
    ///
    /// [`Error::Write`] where it could not be left.
    pub fn restart_for(&self, reason: Restart, said: &str) -> Result<(), Error> {
        use atomos_syscall_process::replacement::{Attributes, Existing, replace};
        let path = self.path(RESTART).join(reason.file());
        // The mode a file is made with, less the unit's umask, as before.
        replace(
            &path,
            Attributes::masked(0o666),
            Existing::Replaced,
            |mut written| std::io::Write::write_all(&mut written, format!("{said}\n").as_bytes()),
        )
        .map_err(|source| Error::Write { path, source })
    }

    /// The reason `reason` -- [`Restart::Written`] or [`Restart::Risked`]
    /// -- to start the machine again into the version `waiting` names, left
    /// in [`RESTART`] with that version and the deadline its manifest
    /// signs, a line each as [`atomos_setting_lines`] writes them: what the
    /// unit that waits for the restart's moment and the report read
    /// ([`Machine::waiting`], M9.63), the manifest being kept nowhere once
    /// the version is written. The other of the two is taken away first,
    /// so that a version pushed again with the quorum kept leaves no
    /// `risked` of an earlier push that risked it, nor the other way round.
    /// Written whole beside it and put in its place, readable by all -- the
    /// wait runs as an account of its own (`atomos-restart`) -- so that it
    /// never reads one half written.
    ///
    /// # Errors
    ///
    /// [`Error::Write`] where the other could not be taken away, or this
    /// one could not be left.
    pub fn restart_into(&self, reason: Restart, waiting: &Waiting) -> Result<(), Error> {
        let other = if reason == Restart::Risked {
            Restart::Written
        } else {
            Restart::Risked
        };
        self.restart_cleared_of(other)?;
        let path = self.path(RESTART).join(reason.file());
        let mut writer = atomos_setting_lines::Writer::default();
        // A version and a deadline as their readers take them hold no
        // character a line refuses; one that does is no reason left.
        writer
            .setting("version", &waiting.version)
            .and_then(|writer| writer.setting("deadline", &crate::deadline::said(waiting.deadline)))
            .map_err(|refused| Error::Write {
                path: path.clone(),
                source: std::io::Error::new(std::io::ErrorKind::InvalidInput, refused),
            })?;
        let lines = writer.finish();
        replace(
            &path,
            Attributes::mode(0o644),
            Existing::Replaced,
            |mut file| file.write_all(lines.as_bytes()),
        )
        .map_err(|source| Error::Write { path, source })
    }

    /// The version written and not yet run and its deadline, as the reason
    /// to start the machine again into it says them ([`Machine::restart_into`]):
    /// none where no version's reason is left -- only the trial's, or none.
    ///
    /// # Errors
    ///
    /// [`Error::Read`] where the reason is left and does not read,
    /// [`Error::Waiting`] and [`Error::Unwaited`] where its lines are no
    /// version and deadline.
    pub fn waiting(&self) -> Result<Option<Waiting>, Error> {
        for reason in [Restart::Written, Restart::Risked] {
            let path = self.path(RESTART).join(reason.file());
            let bytes = match std::fs::read(&path) {
                Ok(bytes) => bytes,
                Err(source) if source.kind() == std::io::ErrorKind::NotFound => continue,
                Err(source) => return Err(Error::Read { path, source }),
            };
            let waiting = (|| {
                let mut lines = atomos_setting_lines::read(&bytes)?;
                let version = lines.one("version")?;
                let deadline = lines.one("deadline")?;
                lines.end()?;
                Ok::<_, atomos_setting_lines::Error>((version, deadline))
            })();
            let (version, deadline) = waiting.map_err(|source| Error::Waiting {
                path: path.clone(),
                source,
            })?;
            let unwaited = |said: atomos_setting_lines::Setting<'_>, setting| Error::Unwaited {
                path: path.clone(),
                line: said.line,
                setting,
            };
            if !atomos_update_interface::is_version(version.value) {
                return Err(unwaited(version, "version"));
            }
            let Some(at) = crate::deadline::read(deadline.value) else {
                return Err(unwaited(deadline, "deadline"));
            };
            return Ok(Some(Waiting {
                version: version.value.to_owned(),
                deadline: at,
            }));
        }
        Ok(None)
    }

    /// [`WAITING`] marked: the wait for the moment the machine starts
    /// again runs. Written whole beside it and put in its place, readable
    /// by all.
    ///
    /// # Errors
    ///
    /// [`Error::Write`] where it cannot be left.
    pub fn wait_marked(&self) -> Result<(), Error> {
        let path = self.path(WAITING);
        replace(
            &path,
            Attributes::mode(0o644),
            Existing::Replaced,
            |mut file| file.write_all(b"waiting\n"),
        )
        .map_err(|source| Error::Write { path, source })
    }

    /// Whether [`WAITING`] is marked: whether a wait for the moment the
    /// machine starts again runs.
    ///
    /// # Errors
    ///
    /// [`Error::Read`] where whether it is there cannot be read.
    pub fn waited_for(&self) -> Result<bool, Error> {
        let path = self.path(WAITING);
        match std::fs::metadata(&path) {
            Ok(_) => Ok(true),
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(source) => Err(Error::Read { path, source }),
        }
    }

    /// The reasons to start the machine again left in [`RESTART`]: what the
    /// admission of a restart on a server of a cluster reads (roadmap
    /// M5.244) -- a file of another name is no reason, and left out.
    ///
    /// # Errors
    ///
    /// [`Error::Read`] where the directory does not list.
    pub fn restarts(&self) -> Result<Vec<Restart>, Error> {
        let directory = self.path(RESTART);
        let listed = std::fs::read_dir(&directory)
            .and_then(Iterator::collect::<Result<Vec<_>, _>>)
            .map_err(|source| Error::Read {
                path: directory.clone(),
                source,
            })?;
        Ok(Restart::ALL
            .into_iter()
            .filter(|reason| {
                listed
                    .iter()
                    .any(|entry| entry.file_name() == reason.file())
            })
            .collect())
    }
    /// The last version the machine ran and marked good, as
    /// the unit that reads the minimum read the TPM's record of it into
    /// [`atomos_image::floor::DIRECTORY`] (decision 0094,
    /// [`crate::kept::left`]): lost where the TPM holds no index at the
    /// record's handle -- taken away, as atomos Setup defines it --, where
    /// the index there holds no version, never written or written as none,
    /// and where it is of the record's shape under another write policy.
    ///
    /// # Errors
    ///
    /// [`Error::Unfloored`] for what is there and does not read, and
    /// [`Error::Unrecorded`] for a record the unit could not read -- the
    /// TPM refused, another program's index at its handle -- or nothing
    /// left of it at all: none of which is taken for a record taken away.
    pub fn proven(&self) -> Result<Proven, Error> {
        use atomos_image::floor::proven::{ABSENT, FAILED, Record, UNBOUND, UNWRITTEN, VALUE};
        if let Some(failed) = self.left(FAILED)? {
            return Err(Error::Unrecorded {
                said: String::from_utf8_lossy(&failed).trim_end().to_owned(),
            });
        }
        for (mark, lost) in [
            (ABSENT, Lost::Absent),
            (UNWRITTEN, Lost::Empty),
            (UNBOUND, Lost::Unbound),
        ] {
            if self.left(mark)?.is_some() {
                return Ok(Proven::Lost(lost));
            }
        }
        let Some(value) = self.left(VALUE)? else {
            return Err(Error::Unrecorded {
                said: "the unit left nothing of it".to_owned(),
            });
        };
        let count = <[u8; 8]>::try_from(value.as_slice()).map_err(|_| Error::Unrecorded {
            said: format!("{} bytes left of it, where it holds 8", value.len()),
        })?;
        Ok(Record {
            count: u64::from_be_bytes(count),
        }
        .day()
        .map_or(Proven::Lost(Lost::Empty), |day| {
            Proven::Of(Day::at(0).days_later(day))
        }))
    }

    /// The directory the unit that reads the minimum leaves what it read
    /// in, [`atomos_image::floor::DIRECTORY`], under the root.
    #[must_use]
    pub fn floor_directory(&self) -> PathBuf {
        self.path(atomos_image::floor::DIRECTORY.trim_start_matches('/'))
    }

    /// `file` of [`atomos_image::floor::DIRECTORY`], under the root.
    fn floored(&self, file: &str) -> PathBuf {
        self.path(&format!(
            "{}/{file}",
            atomos_image::floor::DIRECTORY.trim_start_matches('/')
        ))
    }

    /// What the unit that reads the minimum left in
    /// [`atomos_image::floor::DIRECTORY`] as `file`; none where it left none.
    fn left(&self, file: &str) -> Result<Option<Vec<u8>>, Error> {
        let path = self.floored(file);
        match std::fs::read(&path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(Error::Unfloored { path, source }),
        }
    }

    /// The minimum version the machine's TPM holds, as its unit read it
    /// into [`atomos_image::floor::DIRECTORY`] (decision 0078,
    /// [`crate::kept::left`]): read there, as the writer's sandbox reaches no
    /// TPM; the unit held it to the Name atomos defines it with before it
    /// read it. Where it could not, why, as it said it.
    ///
    /// # Errors
    ///
    /// [`Error::Unfloored`] where the unit left nothing -- the unit has not
    /// run -- and [`Error::Floor`] where it could not read the counter, or
    /// what it left is not a count.
    pub fn floor(&self) -> Result<atomos_image::floor::Floor, Error> {
        use atomos_image::floor::{COUNT, FAILED, Floor};
        if let State::Installed(installed) = &self.state {
            return installed.floor.clone().map_err(|said| Error::Installed {
                what: "the minimum version its TPM holds",
                said,
            });
        }
        if let Some(failed) = self.left(FAILED)? {
            return Err(Error::Floor {
                said: String::from_utf8_lossy(&failed).trim_end().to_owned(),
            });
        }
        let Some(count) = self.left(COUNT)? else {
            return Err(Error::Unfloored {
                path: self.floored(COUNT),
                source: std::io::ErrorKind::NotFound.into(),
            });
        };
        let count = <[u8; 8]>::try_from(count.as_slice()).map_err(|_| Error::Floor {
            said: format!("{} bytes left of it, where it holds 8", count.len()),
        })?;
        Ok(Floor {
            count: u64::from_be_bytes(count),
        })
    }

    /// The minimum version the machine's TPM holds ([`Machine::floor`]), as
    /// it stands on `today` -- by the clock its keeper set, where the writer and
    /// the raise judge it.
    ///
    /// # Errors
    ///
    /// What [`Machine::floor`] refuses.
    pub fn minimum(&self, today: Day) -> Result<crate::floor::Minimum, Error> {
        Ok(crate::floor::Minimum::of(self.floor()?, today))
    }

    /// The root hash the running system was verified against: the one the
    /// identifier of the verified root's device names, as the kernel shows
    /// it (`dm/uuid`), which `atomos-init` made the device with from the root
    /// hash it loaded dm-verity's table with -- the root hash of the signed
    /// command line of the UKI that booted, whatever its file on the ESP is
    /// named ([`atomos_init::verity::identifier`]): what an update's is told
    /// apart from, and what the report says. Read there, which every unit that sees `/sys`
    /// reads, and which the kernel keeps unchanged for the device's life;
    /// not from the table, which the kernel shows only to `CAP_SYS_ADMIN`,
    /// nor from `/proc/cmdline`, which no unit's sandbox shows
    /// (`ProcSubset=pid`), nor from a UKI on the ESP, which is a file chosen
    /// by a name nothing signs (measurement 0227).
    ///
    /// # Errors
    ///
    /// [`Error::Slotless`] where the kernel shows no verified root,
    /// [`Error::Read`], or [`Error::Unrooted`] for an identifier that names
    /// no root hash as `atomos-init` makes it.
    pub fn root_hash(&self) -> Result<[u8; 32], Error> {
        if let State::Installed(installed) = &self.state {
            return Ok(installed.root_hash);
        }
        let path = self.verified()?.join("dm/uuid");
        let shown = std::fs::read_to_string(&path).map_err(|source| Error::Read {
            path: path.clone(),
            source,
        })?;
        atomos_init::verity::identifier::read(&shown)
            .map_err(|source| Error::Unrooted { path, source })
    }

    /// The device-mapper's device [`VERIFIED_ROOT`], under the root's
    /// `/sys/class/block`.
    fn verified(&self) -> Result<PathBuf, Error> {
        let block = self.path(BLOCK);
        self.block_devices()?
            .into_iter()
            .map(|name| block.join(name))
            .find(|device| {
                std::fs::read_to_string(device.join("dm/name"))
                    .is_ok_and(|name| name.trim() == VERIFIED_ROOT)
            })
            .ok_or_else(|| Error::Slotless {
                why: format!("the kernel shows no verified root, {VERIFIED_ROOT:?}"),
            })
    }

    /// The partitions the verified root reads, by the kernel's names for
    /// them and their numbers, `259:2` -- the system's, then its verity
    /// partition's, as the kernel lists them beneath the device-mapper's
    /// device [`VERIFIED_ROOT`].
    fn running(&self) -> Result<Vec<(String, String)>, Error> {
        let block = self.path(BLOCK);
        let verified = self.verified()?;
        let slaves = verified.join("slaves");
        let mut beneath: Vec<String> = std::fs::read_dir(&slaves)
            .map_err(|source| Error::Read {
                path: slaves.clone(),
                source,
            })?
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().into_string().ok())
            .collect();
        beneath.sort();
        let numbers: Vec<(String, String)> = beneath
            .into_iter()
            .filter_map(|name| {
                let numbers = std::fs::read_to_string(block.join(&name).join("dev")).ok()?;
                Some((name, numbers.trim().to_owned()))
            })
            .collect();
        if numbers.is_empty() {
            return Err(Error::Slotless {
                why: format!(
                    "the kernel shows no partition beneath {}",
                    verified.display()
                ),
            });
        }
        Ok(numbers)
    }

    /// Where the partition udev links as `link` under [`LINKS`] is, under
    /// the root.
    #[must_use]
    pub fn link(&self, link: &str) -> PathBuf {
        self.path(LINKS.trim_start_matches('/')).join(link)
    }

    /// The numbers of the device udev links as `link`, as the kernel shows
    /// them.
    fn linked_numbers(&self, link: &str) -> Result<String, Error> {
        let path = self.link(link);
        let target = std::fs::read_link(&path).map_err(|source| Error::Read {
            path: path.clone(),
            source,
        })?;
        let name = target.file_name().ok_or_else(|| Error::Slotless {
            why: format!("{} points at {}", path.display(), target.display()),
        })?;
        let numbers = self.path(BLOCK).join(name).join("dev");
        std::fs::read_to_string(&numbers)
            .map(|read| read.trim().to_owned())
            .map_err(|source| Error::Read {
                path: numbers,
                source,
            })
    }

    /// The slot the machine does not run from, by the links udev made: the
    /// one neither of whose partitions the verified root reads.
    ///
    /// # Errors
    ///
    /// [`Error::Slotless`] where the verified root reads from neither slot,
    /// or from both; [`Error::Read`] for a link or a number that could not
    /// be read.
    pub fn free_slot(&self) -> Result<SlotName, Error> {
        if let State::Installed(installed) = &self.state {
            return Ok(installed.good.other());
        }
        let running: Vec<String> = self
            .running()?
            .into_iter()
            .map(|(_, numbers)| numbers)
            .collect();
        let mut free = Vec::new();
        for slot in SlotName::ALL {
            let [system, verity] = slot.links();
            let numbers = [self.linked_numbers(&system)?, self.linked_numbers(&verity)?];
            if !numbers.iter().any(|numbers| running.contains(numbers)) {
                free.push(slot);
            }
        }
        match free.as_slice() {
            [slot] => Ok(*slot),
            _ => Err(Error::Slotless {
                why: format!(
                    "the verified root reads {}, which is not one slot's",
                    running.join(" and ")
                ),
            }),
        }
    }

    /// The disk the machine started from, its table and its two slots --
    /// what udev, which may read any disk, links the slots' partitions by.
    ///
    /// # Errors
    ///
    /// [`Error::Slotless`] where the root was read from no partition of a
    /// disk whose table holds two slots, one of them it; [`Error::Table`]
    /// for a table atomos does not read; [`Error::Read`] for what could not
    /// be read.
    pub fn disk(&self) -> Result<Disk, Error> {
        let slotless = |why: String| Error::Slotless { why };
        let running = self.running()?;
        let (disk_name, number) = self.partition_of(&running[0].0)?;
        let Tabled {
            device,
            table,
            slots,
        } = tabled(&self.root, &disk_name)?;
        let slots = slots.ok_or_else(|| {
            slotless(format!(
                "the table of {} does not hold two slots",
                device.display()
            ))
        })?;
        if !slots
            .iter()
            .any(|slot| [slot.system.number, slot.verity.number].contains(&number))
        {
            return Err(slotless(format!(
                "the verified root reads partition {number} of {}, which is neither slot's",
                device.display()
            )));
        }
        Ok(Disk {
            device,
            table,
            slots,
        })
    }

    /// What udev links the block device the kernel names `kernel` by under
    /// [`LINKS`]: a slot's name for its system partition, and the name and
    /// `-verity` for its verity partition, of the disk the machine started
    /// from -- nothing for any other device.
    ///
    /// # Errors
    ///
    /// As [`Machine::disk`]: a machine that runs from no slot has no links.
    pub fn linked(&self, kernel: &str) -> Result<Option<String>, Error> {
        // A name of the kernel's, which never holds a path.
        if kernel.is_empty() || kernel.contains('/') || kernel.starts_with('.') {
            return Ok(None);
        }
        let disk = self.disk()?;
        let disk_name = disk
            .device
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default();
        let number: Option<u32> = std::fs::read_to_string(
            self.path(BLOCK)
                .join(disk_name)
                .join(kernel)
                .join("partition"),
        )
        .ok()
        .and_then(|read| read.trim().parse().ok());
        Ok(number.and_then(|number| {
            SlotName::ALL
                .into_iter()
                .zip(&disk.slots)
                .find_map(|(name, slot)| {
                    let [system, verity] = name.links();
                    if slot.system.number == number {
                        Some(system)
                    } else if slot.verity.number == number {
                        Some(verity)
                    } else {
                        None
                    }
                })
        }))
    }

    /// The names of the kernel's block devices, in order.
    fn block_devices(&self) -> Result<Vec<String>, Error> {
        let block = self.path(BLOCK);
        let mut names: Vec<String> = std::fs::read_dir(&block)
            .map_err(|source| Error::Read {
                path: block.clone(),
                source,
            })?
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().into_string().ok())
            .collect();
        names.sort();
        Ok(names)
    }

    /// The disk the partition the kernel names `partition` is on, by its
    /// name, and the partition's number on it.
    fn partition_of(&self, partition: &str) -> Result<(String, u32), Error> {
        let block = self.path(BLOCK);
        let names = self.block_devices()?;
        let read = |path: PathBuf| std::fs::read_to_string(path).unwrap_or_default();
        let number: u32 = read(block.join(partition).join("partition"))
            .trim()
            .parse()
            .map_err(|_| Error::Slotless {
                why: format!("{partition} is a whole disk, not a slot's partition"),
            })?;
        let disk = names
            .iter()
            .find(|name| block.join(name).join(partition).is_dir())
            .ok_or_else(|| Error::Slotless {
                why: format!("the kernel names no disk {partition} is a partition of"),
            })?;
        Ok((disk.clone(), number))
    }
}

/// A disk's table, read by [`tabled`].
#[derive(Debug)]
pub(crate) struct Tabled {
    /// The disk's device.
    pub(crate) device: PathBuf,
    /// Its table.
    pub(crate) table: gpt::Found,
    /// Its two slots, A then B, where it holds them.
    pub(crate) slots: Option<[Slot; 2]>,
}

/// Why a disk's table was not read ([`tabled`]).
#[derive(Debug)]
pub(crate) enum Untabled {
    /// The kernel does not say the disk's sectors, or says sectors no disk
    /// atomos lays out has: why.
    Sectors(String),
    /// The disk could not be read.
    Read {
        /// The disk.
        path: PathBuf,
        /// What the kernel said.
        source: std::io::Error,
    },
    /// Its table is none atomos reads.
    Table {
        /// The disk.
        disk: PathBuf,
        /// Why.
        source: gpt::Malformed,
    },
}

impl From<Untabled> for Error {
    fn from(untabled: Untabled) -> Self {
        match untabled {
            Untabled::Sectors(why) => Self::Slotless { why },
            Untabled::Read { path, source } => Self::Read { path, source },
            Untabled::Table { disk, source } => Self::Table { disk, source },
        }
    }
}

/// The table of the disk the kernel names `disk`, under `root` -- `/`, or a
/// test's directory -- read in the disk's own sectors as the kernel says
/// them, which the installer laid it out in (decision 0133): 512 bytes or
/// 4096, never assumed where the kernel does not say it; and its two slots,
/// where it holds them ([`disk::slots`]). The one reader of a disk's table
/// for the machine that runs ([`Machine::disk`]) and for an installed one
/// read from its disk (`crate::installed::laid`).
///
/// # Errors
///
/// [`Untabled`].
pub(crate) fn tabled(root: &Path, disk: &str) -> Result<Tabled, Untabled> {
    let block = root.join(BLOCK).join(disk);
    let size =
        std::fs::read_to_string(block.join("queue/logical_block_size")).map_err(|source| {
            Untabled::Sectors(format!(
                "the kernel does not say the sectors of {disk}: {}",
                atomos_error::said(&source)
            ))
        })?;
    // Read as the machine's hardware reader reads it: one reader of the
    // file for every program.
    let bytes = atomos_hardware::sysfs::sector_size(&size).ok_or_else(|| {
        Untabled::Sectors(format!(
            "the kernel says the sectors of {disk} are {size:?}, which no kernel writes"
        ))
    })?;
    let sector = sector::Size::try_from(u64::from(bytes)).map_err(|_| {
        Untabled::Sectors(format!(
            "the kernel says {disk} has sectors of {bytes} bytes, which no disk atomos lays out has"
        ))
    })?;
    let device = root.join("dev").join(disk);
    let mut front = vec![0u8; gpt::front_bytes(sector)];
    std::fs::File::open(&device)
        .and_then(|opened| opened.read_exact_at(&mut front, 0))
        .map_err(|source| Untabled::Read {
            path: device.clone(),
            source,
        })?;
    let table = gpt::read(&front, sector).map_err(|source| Untabled::Table {
        disk: device.clone(),
        source,
    })?;
    let slots = disk::slots(&table);
    Ok(Tabled {
        device,
        table,
        slots,
    })
}

/// The clocks `clocks` as the brake reads them, beside what was `sensed`
/// of the boot and the TPM's clock -- or why nothing was ([`Sensing`]).
fn sensing(
    clocks: crate::braked::Clocks,
    sensed: Result<atomos_brake::clock::Sensed, String>,
) -> Sensing {
    let crate::braked::Clocks {
        wall,
        boottime,
        synchronised,
    } = clocks;
    match sensed {
        Ok(sensed) => Sensing {
            now: atomos_brake::clock::Reading::taken(wall, boottime, synchronised, Some(&sensed)),
            safe: sensed.tpm.is_none_or(|tpm| tpm.safe),
            unsensed: None,
        },
        Err(why) => Sensing {
            now: atomos_brake::clock::Reading::taken(wall, boottime, synchronised, None),
            safe: true,
            unsensed: Some(why),
        },
    }
}

impl Anchor for Machine {
    type Error = Error;

    /// The velocity brake's ledger anchor in the TPM
    /// ([`atomos_cryptography::tpm_policy::nv::NvIndex::LedgerAnchor`]), as
    /// the brake's clock unit read it into [`atomos_brake::clock::ANCHOR`]
    /// before this pass ([`crate::kept::left_anchor`]): counted, still at
    /// the count it was begun at as the record beside it says, or never
    /// counted.
    ///
    /// # Errors
    ///
    /// [`Error::Anchor`] where the unit could not read it, or what it left
    /// is no reading; [`Error::Read`] where what it left does not read.
    fn held(&self) -> Result<Reading, Error> {
        use crate::kept::{ANCHOR_FAILED, ANCHOR_READING, anchor_left};
        if let State::Installed(installed) = &self.state {
            return installed
                .anchor
                .clone()
                .map_err(|said| Error::Anchor(crate::kept::Unleft::Refused(said)));
        }
        let directory = self.path(atomos_brake::clock::ANCHOR.trim_start_matches('/'));
        let read = |name: &str| {
            let path = directory.join(name);
            match std::fs::read_to_string(&path) {
                Ok(text) => Ok(Some(text)),
                Err(source) if source.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(source) => Err(Error::Read { path, source }),
            }
        };
        let failed = read(ANCHOR_FAILED)?;
        let reading = read(ANCHOR_READING)?;
        anchor_left(reading.as_deref(), failed.as_deref()).map_err(Error::Anchor)
    }
}
