// SPDX-License-Identifier: Apache-2.0

//! The machine's ID, from the ESP it booted from, into the new root (Q-130).
//!
//! What is decided is in [`atomos_init::esp`]; this is the doing of it, in
//! order: ask the firmware's variable which partition the UKI came from, load
//! the drivers that could show the disk it is on -- the image's own, by the
//! aliases its kernel's modules declare -- find the partition by reading
//! the GPT of the disk the verified slot is on, the one the machine started
//! from (decision 0067, amended 2026-12-31), mount it where the running
//! machine finds it, and read the ID there or make one. A partition on
//! another disk carrying the same GUID -- the GUID is no secret -- is said,
//! and never mounted, read or written.
//!
//! **Never a reason to stop the boot.** A machine that cannot keep its ID
//! starts with one systemd makes for the boot, which is what every machine
//! had before this existed, and says so on its console.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::ops::ControlFlow;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_hardware::drivers::Families;
use atomos_init::arrival::{self, Waited};
use atomos_init::boot::ModuleTable;
use atomos_init::esp;
use atomos_init::peripherals::search::Search;
use atomos_init::slot;
use atomos_journal::Priority;
use atomos_kernel_modules::builtin::Builtin;
use atomos_kernel_modules::tree::Tree;
use atomos_kernel_modules::{Name, aliases, dependencies, soft};
use atomos_syscall::net::netlink::uevent::{self, Heard};
use atomos_syscall_process::kept::Directory;
use atomos_syscall_process::replacement::{Attributes, Existing};
use atomos_uefi_identifiers::Variable;
use atomos_uefi_variables::{Value, Variables};

use crate::sys;

/// How long the disk the firmware booted from is waited for once its drivers
/// are loaded: a USB stick takes seconds to be counted, a virtual disk none.
const PATIENCE: Duration = Duration::from_secs(15);

atomos_error::error! {
    /// Why the ID, or the name from it, could not be kept.
    #[derive(Debug)]
    pub(crate) enum Error {
        /// A file could not be read.
        #[error("reading {}: {why}", path.display())]
        Unread {
            /// The file.
            path: PathBuf,
            /// What the system said.
            why: std::io::Error,
        },
        /// A file could not be written.
        #[error("writing {}: {why}", path.display())]
        Unwritten {
            /// The file.
            path: PathBuf,
            /// What the system said.
            why: std::io::Error,
        },
        /// A file could not be created.
        #[error("creating {}: {why}", path.display())]
        Uncreated {
            /// The file.
            path: PathBuf,
            /// What the system said.
            why: std::io::Error,
        },
        /// A directory could not be made.
        #[error("making {}: {why}", path.display())]
        Unmade {
            /// The directory.
            path: PathBuf,
            /// What the system said.
            why: std::io::Error,
        },
        /// The kernel's release could not be read.
        #[error("reading the kernel's release: {why}")]
        Release {
            /// What the system said.
            why: std::io::Error,
        },
        /// The ESP could not be mounted.
        #[error("mounting {}: {why}", partition.display())]
        Unmounted {
            /// Its device.
            partition: PathBuf,
            /// What the system said.
            why: std::io::Error,
        },
        /// The ESP could not be let go of once its ID could not be kept on it.
        #[error(
            "{unkept}; and {} stays at {}, as unmounting it failed: {why}",
            partition.display(),
            esp::RUNNING_AT
        )]
        StillMounted {
            /// Its device.
            partition: PathBuf,
            /// Why the ID could not be kept on it.
            unkept: Box<Error>,
            /// What the system said.
            why: std::io::Error,
        },
        /// The file holds no machine ID.
        #[error("{} is not a machine ID, and is left as it is", path.display())]
        NotAnId {
            /// The file.
            path: PathBuf,
        },
        /// The file is not there on an ESP whose pools' record names a pool:
        /// the machine ran, so its ID is lost (the owner's D-20261225-0413-3).
        #[error(
            "{} is not there, and {} names a pool this machine created, so it ran before: its ID \
             is lost, and no new one is written in its place",
            path.display(),
            record.display()
        )]
        Lost {
            /// The ID's file.
            path: PathBuf,
            /// The pools' record.
            record: PathBuf,
        },
        /// The kernel's randomness could not be drawn.
        #[error("drawing the kernel's randomness: {why}")]
        Undrawn {
            /// What the kernel answered.
            why: atomos_syscall_process::Errno,
        },
        /// The EFI variables could not be mounted.
        #[error("mounting the EFI variables: {why}")]
        VariablesUnmounted {
            /// What the system said.
            why: std::io::Error,
        },
        /// The EFI variables could not be let go of.
        #[error("unmounting the EFI variables: {why}")]
        VariablesStillMounted {
            /// What the system said.
            why: std::io::Error,
        },
        /// The firmware's variable could not be read: said by the variable's
        /// own file.
        #[error("{}", atomos_error::said(.0))]
        VariableUnread(atomos_uefi_variables::Error),
        /// The firmware's variable could not be written: said by the
        /// variable's own file.
        #[error("{}", atomos_error::said(.0))]
        VariableUnwritten(atomos_uefi_variables::Error),
        /// The firmware's variable holds no partition's GUID.
        #[error(
            "{} does not hold a partition's GUID",
            Variable::LOADER_DEVICE_PART_UUID
        )]
        Unguided,
        /// The disk of the verified slot carries no partition with the GUID
        /// the firmware names.
        #[error(
            "{}, the disk of the slot verified at this start, holds no partition with the GUID the \
             firmware names ({}): the machine has no ESP of its own",
            disk.display(),
            Variable::LOADER_DEVICE_PART_UUID
        )]
        NotOnTheStartedDisk {
            /// The disk, as `/dev` names it.
            disk: PathBuf,
        },
        /// No disk showed a slot holding the system in time.
        #[error(
            "no disk shows a slot whose verity partition's top block hashes to the root hash within \
             {} s: the system the command line names is on no disk here",
            PATIENCE.as_secs()
        )]
        NoSlot,
        /// The system on another disk than the one the machine started from.
        #[error(
            "the system the command line names is on a disk the machine did not start from -- an \
             installation medium of the same build, or another machine's disk -- and on none it did \
             within {} s: it is not started from there",
            PATIENCE.as_secs()
        )]
        NotOnTheBootedDisk,
        /// The system on two disks whose ESPs both carry the GUID the firmware
        /// names.
        #[error(
            "the system the command line names is on two disks whose ESPs both carry the GUID of \
             the one the machine started from -- two copies of one image: which it started from is \
             not known, and neither is started, as an update would write the other"
        )]
        TwoDisks,
        /// The kernel's hash could not be asked.
        #[error("hashing a slot's top block with the kernel's SHA-256: {why}")]
        Unhashed {
            /// What the kernel said.
            why: atomos_syscall_process::Errno,
        },
        /// A file of `depmod`'s is not of its form.
        #[error("reading {}: {why}", path.display())]
        Unformed {
            /// The file.
            path: PathBuf,
            /// What is wrong with it, said whole.
            why: String,
        },
        /// A module could not be loaded.
        #[error(transparent)]
        Unloaded(#[from] Unloaded),
        /// The kernel's announcements of its devices could not be heard.
        #[error("hearing the kernel's announcements of its devices: {why}")]
        Unheard {
            /// What the system said.
            why: std::io::Error,
        },
    }
}

atomos_error::error! {
    /// A module the kernel did not load.
    #[error("loading {file}: {why}")]
    #[derive(Debug)]
    pub(crate) struct Unloaded {
        /// The module's file.
        file: String,
        /// What the system said, its error number kept.
        why: std::io::Error,
    }
}

/// The kernel's announcements of its devices, heard on a socket of the
/// kernel's group opened before a driver is loaded, as a wait for a disk
/// hears them ([`atomos_init::arrival`]).
pub(crate) struct Kernel {
    socket: OwnedFd,
    buffer: Vec<u8>,
}

impl Kernel {
    /// Listening from now on.
    fn listening() -> Result<Self, Error> {
        let socket = sys::announcements().map_err(|why| Error::Unheard { why })?;
        Ok(Self::over(socket))
    }

    /// Hearing what comes on `socket`, whose reads do not wait.
    fn over(socket: OwnedFd) -> Self {
        Self {
            socket,
            buffer: vec![0; uevent::LONGEST],
        }
    }
}

impl arrival::Announcements for Kernel {
    type Error = Error;

    /// Every announcement waiting read, each time the socket has one,
    /// until one calls for a look: when the socket said so.
    fn heard(&mut self, deadline: Instant) -> Result<Option<Instant>, Error> {
        let unheard = |why| Error::Unheard { why };
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() || !sys::readable(&self.socket, left).map_err(unheard)? {
                return Ok(None);
            }
            let ready = Instant::now();
            let (mut look, mut ended) = (false, false);
            sys::queued(&self.socket, &mut self.buffer, |heard| {
                ended |= *heard == Heard::Ended;
                look |= arrival::calls_for_a_look(heard);
            })
            .map_err(unheard)?;
            if ended {
                return Err(unheard(std::io::ErrorKind::UnexpectedEof.into()));
            }
            if look {
                return Ok(Some(ready));
            }
        }
    }
}

/// How the ID came to be.
enum Kept {
    /// It was on the ESP.
    Read { id: String, booted: Booted },
    /// There was none, and one was made and written there.
    Made { id: String, booted: Booted },
    /// There was none, on an ESP of a machine that ran: lost, and none
    /// made; the ESP kept mounted for the machine.
    Lost { lost: Error, booted: Booted },
    /// The firmware named no partition: the machine did not boot from a
    /// disk.
    NoDisk,
}

/// The ESP the machine started from: its device.
pub(crate) struct Booted {
    partition: String,
}

/// Put the machine's ID into the new root, under `root`, from the ESP on
/// the disk of `slot`, the slot verified at this start, and say what came
/// of it.
pub(crate) fn keep(lower: &Path, root: &Path, slot: &Slot) {
    use atomos_journal::Priority::{Error as Grave, Info, Warning};
    let (said, priority) = match kept(lower, root, slot) {
        Ok(Kept::Lost { lost, booted }) => (lost_said(&lost, &booted), Grave),
        Ok(Kept::Read { id, booted }) => (
            format!(
                "atomos-init: the machine ID is {id}, kept on {}, which is at {} for the machine\n",
                booted.partition,
                esp::RUNNING_AT
            ),
            Info,
        ),
        Ok(Kept::Made { id, booted }) => (
            format!(
                "atomos-init: the machine ID is {id}, made now and kept on {}, which is at {} for \
                 the machine\n",
                booted.partition,
                esp::RUNNING_AT
            ),
            Info,
        ),
        Ok(Kept::NoDisk) => (
            "atomos-init: booted from no disk, so the machine ID is made for this boot\n"
                .to_owned(),
            Info,
        ),
        Err(error) => (
            format!(
                "atomos-init: the machine ID is made for this boot, because it could not be \
                 kept on the ESP: {}\n",
                atomos_error::said(&error)
            ),
            Warning,
        ),
    };
    crate::say(priority, &said);
}

/// The ESP's machine record, read off the ESPs the kernel shows before the
/// vault opens -- the one on the disk of the slot verified at this start
/// first, `carried`'s own, and no more than [`esp::record::ESPS`] in all
/// ([`esp::record::read`]); every other carrier of its GUID, on another
/// disk, never read -- and
/// handed on below `root` to the unit that opens the vault
/// ([`esp::record`], decision 0304 §3); what was found said. Never a reason
/// to stop the start: a machine whose record is not handed opens its vault
/// from the seal its ESP's tree keeps, where it keeps one.
#[expect(
    clippy::disallowed_methods,
    reason = "PID 1 links the C library alone: the kernel's SHA-256 (decision 0039, CONTRIBUTING.md §13)"
)]
pub(crate) fn record(root: &Path, carried: &esp::Carried<PathBuf>) {
    let machine = Path::new(MACHINE);
    let mut found = Vec::new();
    for disk in disks(machine) {
        let Some((entries, size)) = entries_on(machine, &disk) else {
            continue;
        };
        for (number, guid) in esp::record::esps(&entries, size) {
            if let Some(device) = node(machine, &disk, number)
                && !carried.others.contains(&device)
            {
                found.push((carried.own.as_ref() == Some(&device), (device, guid)));
            }
        }
    }
    // The started disk's ESP first, so that it is read whatever ESPs other
    // disks bring, past the bound of those read.
    found.sort_by_key(|(own, _)| !own);
    let read = esp::record::read(found, |(device, guid)| {
        let copies = std::fs::File::open(&device)
            .and_then(|mut file| Ok((file.seek(SeekFrom::End(0))?, file)))
            .map_or_else(esp::record::unopened, |(length, file)| {
                esp::record::copies(&file, guid, length, atomos_syscall::net::alg::sha256)
            });
        (device.display().to_string(), copies)
    });
    for (priority, line) in record_said(&esp::record::hand(root, &read)) {
        crate::say(priority, &line);
    }
}

/// What PID 1 says of the machine record `handed` on, one line each with
/// its priority: every finding and the count of the sets handed on, or why
/// nothing was -- and nothing of a machine that keeps no record.
fn record_said(
    handed: &Result<Option<esp::record::Handed>, std::io::Error>,
) -> Vec<(Priority, String)> {
    use Priority::{Info, Warning};
    match handed {
        Ok(None) => Vec::new(),
        Ok(Some(handed)) => handed
            .findings
            .iter()
            .map(|finding| (Info, format!("atomos-init: the machine record: {finding}")))
            .chain(std::iter::once((
                Info,
                format!(
                    "atomos-init: the sets of the vault's files the machine record hands on to \
                     the unit that opens it: {}",
                    handed.sets
                ),
            )))
            .collect(),
        Err(why) => vec![(
            Warning,
            format!(
                "atomos-init: the machine record is not handed on, so the vault opens from the \
                 seal its ESP's tree keeps, where it keeps one: {}",
                atomos_error::said(why)
            ),
        )],
    }
}

/// What is said of a machine ID lost on the ESP `booted`: an error, on the
/// console and in the journal, with what this boot runs on, what waits, and
/// the ways back (the owner's D-20261225-0413-3: "what is missing is an
/// error ..., never created empty").
fn lost_said(lost: &Error, booted: &Booted) -> String {
    format!(
        "atomos-init: the machine ID is lost: {}. This boot runs on an ID systemd makes for it \
         alone; the host ID every pool of this machine was imported under is not this boot's, \
         so no pool is imported -- never by force -- and nothing kept on one starts, the \
         journal staying in memory. The machine's DHCP requests keep the identifier made of \
         its card's address, but a device of a class, named of its ID, is named anew at each \
         start, and its requests carry that name. \
         Put the machine's ID back as {} on {}, which is at {} -- from another disk of its boot \
         set, which keeps the same file, or from the machine's records -- and start the \
         machine again\n",
        atomos_error::said(lost),
        esp::ID_FILE,
        booted.partition,
        esp::RUNNING_AT
    )
}

/// A class's device named from its ID (Q-273), under `root`: the `?` of the
/// host name the build wrote filled with the ID's digits, in `/etc/hostname`
/// and in the hosts file's line, before systemd reads either. A machine whose
/// ID could not be kept is given one for this boot, so that its name and its
/// ID agree. Nothing for a single machine, whose name is its own.
pub(crate) fn name(root: &Path) {
    use atomos_journal::Priority::{Info, Warning};
    match named(root) {
        Ok(Some(name)) => crate::say(
            Info,
            &format!(
                "atomos-init: the host name is {name}: the class's, with the first digits of its \
                 ID\n"
            ),
        ),
        Ok(None) => {}
        Err(error) => crate::say(
            Warning,
            &format!(
                "atomos-init: the host name is the class's, unfilled, because {}\n",
                atomos_error::said(&error)
            ),
        ),
    }
}

/// [`name`]'s doing: the name filled, or none for a single machine.
fn named(root: &Path) -> Result<Option<String>, Error> {
    let read = |path: &Path| {
        std::fs::read_to_string(path).map_err(|why| Error::Unread {
            path: path.to_owned(),
            why,
        })
    };
    let hostname = root.join("etc/hostname");
    let Ok(written) = std::fs::read_to_string(&hostname) else {
        return Ok(None);
    };
    let template = written.trim();
    // A single machine's name is its own, and its ID is left to systemd
    // where it could not be kept.
    if !atomos_init::host::to_fill(template) {
        return Ok(None);
    }
    let etc = root.join("etc/machine-id");
    let id = if let Some(kept) = std::fs::read(&etc)
        .ok()
        .and_then(|kept| esp::machine_id(&kept))
    {
        kept
    } else {
        let made = esp::fresh_machine_id(drawn()?);
        if let Err(why) = std::fs::write(&etc, format!("{made}\n")) {
            return Err(Error::Unwritten { path: etc, why });
        }
        made
    };
    let Some(name) = atomos_init::host::filled(template, &id) else {
        return Ok(None);
    };
    if let Err(why) = std::fs::write(&hostname, format!("{name}\n")) {
        return Err(Error::Unwritten {
            path: hostname,
            why,
        });
    }
    let hosts = root.join("etc/hosts");
    if let Err(why) = std::fs::write(&hosts, read(&hosts)?.replace(template, &name)) {
        return Err(Error::Unwritten { path: hosts, why });
    }
    Ok(Some(name))
}

/// The ID, read or made, written to the new root's `/etc/machine-id`; the
/// ESP it is kept on -- the one on the disk of `slot`, the slot verified at
/// this start, as the search for it read the disks' tables
/// ([`Slot::carried`]) -- left mounted at [`esp::RUNNING_AT`] under `root`.
fn kept(lower: &Path, root: &Path, slot: &Slot) -> Result<Kept, Error> {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map_err(|why| Error::Release { why })?;
    let modules = Modules::of(&lower.join("usr/lib/modules").join(release.trim()))?;

    if booted_from(&modules)?.is_none() {
        return Ok(Kept::NoDisk);
    }
    let partition = slot
        .carried
        .own
        .clone()
        .ok_or_else(|| Error::NotOnTheStartedDisk {
            disk: Path::new("/dev").join(&slot.disk),
        })?;
    if !slot.carried.others.is_empty() {
        crate::say(
            atomos_journal::Priority::Warning,
            &carried_twice(&partition, &slot.carried.others),
        );
    }
    for module in esp::FAT_MODULES {
        modules.load(module)?;
    }
    let started = esp::Started {
        version: variable(&modules, &Variable::LOADER_ENTRY_SELECTED)
            .ok()
            .flatten()
            .and_then(|entry| slot::version(&entry).ok()),
        counted: variable(&modules, &Variable::LOADER_BOOT_COUNT_PATH)
            .ok()
            .flatten()
            .and_then(|path| slot::counted_file(&path))
            .map(|counted| counted.name),
    };
    repaired(&partition, &started);
    // Mounted once, where the running machine finds it (decision 0061):
    // every read-write mount marks the volume as held for writing in its
    // boot sector until it is let go, so one mount writes that sector half
    // as often as two, and on a volume a cut power left marked the kernel
    // warns once.
    let at = root.join(esp::RUNNING_AT.trim_start_matches('/'));
    std::fs::create_dir_all(&at).map_err(|why| Error::Unmade {
        path: at.clone(),
        why,
    })?;
    if let Err(error) = sys::mount_inert(
        &partition.display().to_string(),
        &at,
        "vfat",
        esp::RUNNING_OPTIONS,
    ) {
        return Err(Error::Unmounted {
            partition,
            why: error,
        });
    }
    let kept = read_or_make(&at).and_then(|(id, made)| {
        let etc = root.join("etc/machine-id");
        std::fs::write(&etc, format!("{id}\n"))
            .map(|()| (id, made))
            .map_err(|why| Error::Unwritten { path: etc, why })
    });
    let (id, made) = match kept {
        Ok(kept) => kept,
        // The machine's own ESP: kept mounted for it -- its updates and its
        // boot's assessment are there -- and nothing written on it.
        Err(lost @ Error::Lost { .. }) => {
            return Ok(Kept::Lost {
                lost,
                booted: Booted {
                    partition: partition.display().to_string(),
                },
            });
        }
        Err(error) => {
            // Nothing of the machine's is kept on an ESP its ID is not.
            return Err(match sys::unmount(&at) {
                Ok(()) => error,
                Err(why) => Error::StillMounted {
                    partition,
                    unkept: Box::new(error),
                    why,
                },
            });
        }
    };
    let booted = Booted {
        partition: partition.display().to_string(),
    };
    Ok(if made {
        Kept::Made { id, booted }
    } else {
        Kept::Read { id, booted }
    })
}

/// The ESP at `partition`, before anything mounts it, rid of the names a cut
/// power left on one chain in [`esp::BOOT_IMAGES`] and [`esp::ENTRIES`] --
/// a rename of a UKI's or of an entry's stopped between its two writes --
/// one of each set kept as `started` has it ([`esp::forgotten`]), and of
/// the files a stopped write left in [`esp::DIRECTORY`] or [`esp::ENTRIES`]
/// under a name of its own ([`esp::staged`], [`esp::staged_in_entries`]): what was forgotten said, and what could not be,
/// each set on its own, and what could not be looked at. Never a reason to
/// stop: the kernel's FAT driver taking either name away the usual way
/// would give back clusters the other still names, and the next file
/// written there would be written over (decision 0067).
fn repaired(partition: &Path, started: &esp::Started) {
    use atomos_journal::Priority::{Info, Warning};
    match repairs(partition, started) {
        Ok(done) => {
            for name in done.forgot {
                crate::say(
                    Info,
                    &format!(
                        "atomos-init: {name} on {} named the clusters of another name's, as a \
                         power cut while it was renamed leaves it, and is forgotten\n",
                        partition.display()
                    ),
                );
            }
            for path in done.strays {
                crate::say(
                    Info,
                    &format!(
                        "atomos-init: {path} on {} was a staged file a power cut left -- an \
                         update's UKI whose long name is half-written, or an install's entry \
                         never renamed in place -- alone on its clusters, and is taken away\n",
                        partition.display()
                    ),
                );
            }
            for path in done.staged {
                crate::say(
                    Info,
                    &format!(
                        "atomos-init: {path} on {} was a file the machine was writing when it \
                         stopped, and is forgotten, its clusters kept where the name it was \
                         given holds them\n",
                        partition.display()
                    ),
                );
            }
            for (path, why) in done.unforgotten {
                crate::say(
                    Warning,
                    &format!(
                        "atomos-init: {path} on {} was a file the machine was writing when it \
                         stopped, and could not be forgotten, so it is left: {}\n",
                        partition.display(),
                        atomos_error::said(&why)
                    ),
                );
            }
            for (name, why) in done.left {
                crate::say(
                    Warning,
                    &format!(
                        "atomos-init: {name} on {} names the clusters of another name's, and \
                         could not be forgotten, so both are left: {}\n",
                        partition.display(),
                        atomos_error::said(&why)
                    ),
                );
            }
        }
        Err(why) => crate::say(
            Warning,
            &format!(
                "atomos-init: {} could not be looked at for names a power cut left on one \
                 chain, and is mounted as it is: {}\n",
                partition.display(),
                atomos_error::said(&why)
            ),
        ),
    }
}

/// What [`repairs`] did: the names it forgot, each by its path on the ESP,
/// the stray staged UKIs ([`esp::stray`]) and the install's staged entries
/// ([`esp::staged_entry`]) it took away, each by its path, and those it
/// could not, with why; and the files a write left under a name of its own
/// ([`esp::staged`]) where the machine writes ([`esp::STAGED_IN`]) that it
/// forgot, and those it could not, each by its path on the volume.
#[derive(Debug, Default)]
struct Repaired {
    forgot: Vec<String>,
    strays: Vec<String>,
    left: Vec<(String, atomos_fat::edit::Error)>,
    staged: Vec<String>,
    unforgotten: Vec<(String, atomos_fat::edit::Error)>,
}

/// What [`repaired`] forgot on the ESP at `partition`, synced, as `started`
/// has it; a name that could not be forgotten does not keep the next set
/// from being repaired.
fn repairs(partition: &Path, started: &esp::Started) -> Result<Repaired, atomos_fat::edit::Error> {
    use atomos_fat::edit::{Editor, Error};
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(partition)
        .map_err(Error::Io)?;
    let bytes = file.seek(SeekFrom::End(0)).map_err(Error::Io)?;
    let mut volume = Editor::open(&file, 0, bytes)?;
    let sets = |volume: &Editor<'_>, directory: &str| match volume.sharing(directory) {
        Err(Error::NotADirectory { .. }) => Ok(Vec::new()),
        sharing => sharing,
    };
    let entries = sets(&volume, esp::ENTRIES)?;
    let mut done = each_forgotten(&mut volume, esp::ENTRIES, &entries, started);
    let sharing = sets(&volume, esp::BOOT_IMAGES)?;
    let images = each_forgotten(&mut volume, esp::BOOT_IMAGES, &sharing, started);
    done.forgot.extend(images.forgot);
    done.left.extend(images.left);
    // A staged UKI under its alias alone, on clusters no other name holds:
    // the update cannot tell that through the kernel's driver, and writes
    // nothing while one is there -- taken away, its clusters given back. So
    // is an install's staged entry a cut left before its rename
    // (`atomos install --beside`), which no name of a version shares.
    let alone =
        |set: &[Vec<String>], name: &String| !set.iter().flatten().any(|shared| shared == name);
    let strays: Vec<String> = volume
        .names(esp::BOOT_IMAGES)
        .unwrap_or_default()
        .into_iter()
        .filter(|name| esp::stray(name) && alone(&sharing, name))
        .map(|name| format!("{}/{name}", esp::BOOT_IMAGES))
        .chain(
            volume
                .names(esp::ENTRIES)
                .unwrap_or_default()
                .into_iter()
                .filter(|name| esp::staged_entry(name) && alone(&entries, name))
                .map(|name| format!("{}/{name}", esp::ENTRIES)),
        )
        .collect();
    for path in strays {
        match volume.forgotten(&path) {
            Ok(_) => done.strays.push(path),
            Err(why) => done.left.push((path, why)),
        }
    }
    // A write a stop left under a name of its own ([`esp::STAGING_PREFIX`])
    // where the running machine writes ([`esp::STAGED_IN`]): on the
    // clusters of the name it was given, where its rename was cut short, so
    // forgotten here, where atomos's own FAT code keeps them, and never
    // taken away through the kernel's driver. In the entries, one a cut
    // left under FAT's alias alone too ([`esp::staged_in_entries`]).
    let mut staged = Vec::new();
    for (directory, beneath) in esp::STAGED_IN {
        let form: fn(&str) -> bool = if *directory == esp::ENTRIES {
            esp::staged_in_entries
        } else {
            esp::staged
        };
        staged_in(
            &volume,
            (*directory, form),
            beneath.then_some(esp::STAGED_DEPTH),
            &mut staged,
        );
    }
    for path in staged {
        match volume.forgotten(&path) {
            Ok(_) => done.staged.push(path),
            Err(why) => done.unforgotten.push((path, why)),
        }
    }
    if !done.forgot.is_empty() || !done.strays.is_empty() || !done.staged.is_empty() {
        file.sync_all().map_err(Error::Io)?;
    }
    Ok(done)
}

/// The path of each name in `directory` on `volume` of the form `staged`
/// says ([`esp::staged`], [`esp::staged_in_entries`]), put in `found`, and
/// in each directory beneath it to `depth` levels, where it is given: a
/// directory that does not read gives none.
fn staged_in(
    volume: &atomos_fat::edit::Editor<'_>,
    (directory, staged): (&str, fn(&str) -> bool),
    depth: Option<usize>,
    found: &mut Vec<String>,
) {
    for name in volume.names(directory).unwrap_or_default() {
        if staged(&name) {
            found.push(format!("{directory}/{name}"));
        }
    }
    let Some(depth) = depth.and_then(|depth| depth.checked_sub(1)) else {
        return;
    };
    for inner in volume.directories(directory).unwrap_or_default() {
        staged_in(
            volume,
            (format!("{directory}/{inner}").as_str(), staged),
            Some(depth),
            found,
        );
    }
}

/// The names in [`esp::ENTRIES`] on the ESP the machine started from,
/// read by atomos's own FAT reader, as [`repairs`] reads them, where the
/// search for the slot saw which ESP that is ([`trial_esp`]): nothing where
/// the firmware names no disk, where which carrier of its GUID the machine
/// started from is not known, or where the ESP does not read. What it says,
/// it says on the console at once, before the sentence that ends the boot
/// ([`crate::last_words`]): only the trial of a failed start asks this.
pub(crate) fn entries(modules: &Modules, seen: &esp::Seen<PathBuf>) -> Option<Vec<String>> {
    match booted_from(modules) {
        Ok(Some(_)) => {}
        Ok(None) => {
            crate::last_words(&format!(
                "atomos-init: the firmware names no ESP the machine started from ({}), so the \
                 versions on it are not read\n",
                Variable::LOADER_DEVICE_PART_UUID
            ));
            return None;
        }
        Err(why) => {
            crate::last_words(&format!(
                "atomos-init: which ESP the machine started from could not be read, so the \
                 versions on it are not read: {}\n",
                atomos_error::said(&why)
            ));
            return None;
        }
    }
    let (own, said) = trial_esp(seen);
    crate::last_words(&said);
    let mut file = std::fs::File::open(own?).ok()?;
    let bytes = file.seek(SeekFrom::End(0)).ok()?;
    let volume = atomos_fat::edit::Editor::open(&file, 0, bytes).ok()?;
    volume.names(esp::ENTRIES).ok()
}

/// Of each of `sharing`'s sets in `directory` on `volume`, the names
/// [`esp::forgotten`] gives forgotten, each by its path: each on its own,
/// one that could not be not keeping the next from it.
fn each_forgotten(
    volume: &mut atomos_fat::edit::Editor<'_>,
    directory: &str,
    sharing: &[Vec<String>],
    started: &esp::Started,
) -> Repaired {
    let mut done = Repaired::default();
    for name in sharing.iter().flat_map(|set| esp::forgotten(set, started)) {
        let path = format!("{directory}/{name}");
        match volume.forgotten(&path) {
            Ok(_) => done.forgot.push(path),
            Err(why) => done.left.push((path, why)),
        }
    }
    done
}

/// 128 bits of the kernel's randomness for a new machine ID
/// (`atomos_syscall_process::random::fill`, `getrandom(2)` without flags):
/// drawn once the kernel's generator is seeded, which an ID that is to last
/// the machine's life is worth the wait for -- none, on any kernel this
/// boots -- and through no device file. An ID tells one machine from
/// another and guards nothing: no secret (decision 0074).
fn drawn() -> Result<[u8; 16], Error> {
    let mut random = [0_u8; 16];
    atomos_syscall_process::random::fill(&mut random).map_err(|why| Error::Undrawn { why })?;
    Ok(random)
}

/// The ID on the ESP mounted at `at`, or a new one written there where there
/// is no file and the ESP records no pool -- the machine's first start --,
/// on the disk before this returns -- the directory made for it and the
/// table that gives it room, then the file by the one write of atomos's
/// kept place on the ESP ([`atomos_syscall_process::kept`]), the one
/// replacement (CONTRIBUTING.md §5d rule 52), never over one there -- as
/// the ESP stays mounted for the running machine; and whether it was made.
/// A cut power leaves no file or the whole ID, never one cut short, which
/// every later boot would read as [`Error::NotAnId`]; a file written
/// meanwhile is read.
///
/// # Errors
///
/// [`Error::Lost`] where there is no file and the ESP records a pool the
/// machine created ([`esp::names_a_pool`]): it ran, and its ID is lost --
/// never made again; and what could not be read or written.
fn read_or_make(at: &Path) -> Result<(String, bool), Error> {
    let file = &at.join(esp::ID_FILE);
    let kept = match Directory::on_esp(at) {
        Ok(kept) => kept,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // The ID's own directory, spelt as [`esp::ID_FILE`] and every
            // unit spell it: the kernel names it so from here on.
            let directory = at.join(esp::DIRECTORY);
            std::fs::create_dir_all(&directory)
                // The directory and its entry written out with the whole
                // volume: the replacement syncs the directory it names the
                // file in, and nothing above it.
                .and_then(|()| {
                    Ok(atomos_syscall::fs::syncfs(&std::fs::File::open(
                        &directory,
                    )?)?)
                })
                .and_then(|()| Directory::on_esp(at))
                .map_err(|why| Error::Unmade {
                    path: directory.clone(),
                    why,
                })?
        }
        Err(why) => {
            return Err(Error::Unread {
                path: file.to_owned(),
                why,
            });
        }
    };
    match kept.read(OsStr::new(esp::ID)) {
        Ok(content) => read_id(file, &content),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let record = at.join(esp::POOLS_FILE);
            if esp::names_a_pool(at).map_err(|why| Error::Unread {
                path: record.clone(),
                why,
            })? {
                return Err(Error::Lost {
                    path: file.to_owned(),
                    record,
                });
            }
            made(&kept, file, &esp::fresh_machine_id(drawn()?))
        }
        Err(why) => Err(Error::Unread {
            path: file.to_owned(),
            why,
        }),
    }
}

/// `id` written whole as the machine's, [`esp::ID`] in `kept`, atomos's own
/// directory on the ESP, shown as `file`, by its one write, the one
/// replacement (CONTRIBUTING.md §5d rule 52), never over a file there, and
/// whether it was: an ID another start laid meanwhile is read instead, as
/// the machine's.
fn made(kept: &Directory, file: &Path, id: &str) -> Result<(String, bool), Error> {
    let staged = kept
        .staged(
            OsStr::new(esp::ID),
            (Attributes::masked(0o644), Existing::Refused),
            esp::STAGING_PREFIX,
        )
        .map_err(|why| Error::Uncreated {
            path: file.to_owned(),
            why,
        })?;
    let written = staged
        .content()
        .write_all(format!("{id}\n").as_bytes())
        .and_then(|()| staged.commit());
    match written {
        Ok(()) => Ok((id.to_owned(), true)),
        // Another wrote it meanwhile: that one is the machine's.
        Err(why) if why.kind() == std::io::ErrorKind::AlreadyExists => {
            let content = kept
                .read(OsStr::new(esp::ID))
                .map_err(|why| Error::Unread {
                    path: file.to_owned(),
                    why,
                })?;
            read_id(file, &content)
        }
        Err(why) => Err(Error::Unwritten {
            path: file.to_owned(),
            why,
        }),
    }
}

/// The ID `content` of the file at `file` holds, read rather than made.
fn read_id(file: &Path, content: &[u8]) -> Result<(String, bool), Error> {
    esp::machine_id(content)
        .map(|id| (id, false))
        .ok_or_else(|| Error::NotAnId {
            path: file.to_owned(),
        })
}

/// The partition GUID the firmware's variable names, or nothing on a machine
/// that did not boot from a disk -- or not through EFI at all.
fn booted_from(modules: &Modules) -> Result<Option<[u8; 16]>, Error> {
    variable(modules, &Variable::LOADER_DEVICE_PART_UUID)?
        .map(|variable| esp::partition_guid(&variable).ok_or(Error::Unguided))
        .transpose()
}

/// The firmware's `variable` -- or nothing on a machine that has none, or
/// that did not boot through EFI at all.
pub(crate) fn variable(modules: &Modules, variable: &Variable) -> Result<Option<Value>, Error> {
    let mounted = on_the_variables(modules, |variables| {
        variables.read(variable).map_err(Error::VariableUnread)
    })?;
    let read = mounted.used?;
    mounted.unmounted?;
    Ok(read)
}

/// The TCG Memory Overwrite Request written as atomos asks it, at every
/// start ([`atomos_init::memory_overwrite::to_write`]), through the one
/// writer of the firmware's variables, which lifts the flag the kernel laid
/// on it and lays it again, with the drivers of the initramfs's tree. The
/// request held before, where it was written -- nothing where nothing was:
/// a machine not started through EFI, a firmware that keeps no request, one
/// asked already -- and, apart from it whichever it was, efivarfs left
/// mounted after it.
pub(crate) fn overwrite_asked() -> Mounted {
    let request = Variable::MEMORY_OVERWRITE_REQUEST;
    let mounted = Modules::of(Path::new(atomos_init::boot::MODULE_DIRECTORY)).and_then(|modules| {
        on_the_variables(&modules, |variables| {
            let held = variables.read(&request).map_err(Error::VariableUnread)?;
            atomos_init::memory_overwrite::to_write(held.as_ref()).map_or(Ok(None), |written| {
                variables
                    .replace(&request, written.attributes(), written.data())
                    .map(|()| held)
                    .map_err(Error::VariableUnwritten)
            })
        })
    });
    mounted.unwrap_or_else(|error| Mounted {
        used: Err(error),
        unmounted: Ok(()),
    })
}

/// What was done with the firmware's variables while efivarfs was mounted
/// for it, and whether it was let go of again, each apart.
pub(crate) struct Mounted {
    /// What the use gave.
    pub(crate) used: Result<Option<Value>, Error>,
    /// Efivarfs let go of, or why not.
    pub(crate) unmounted: Result<(), Error>,
}

/// What `used` did with the firmware's variables -- nothing on a machine
/// that did not boot through EFI at all -- efivarfs mounted for it, and
/// whether it was let go of again.
fn on_the_variables(
    modules: &Modules,
    used: impl FnOnce(&Variables) -> Result<Option<Value>, Error>,
) -> Result<Mounted, Error> {
    let efivars = Path::new(atomos_uefi_variables::EFIVARS);
    if !efivars.exists() {
        return Ok(Mounted {
            used: Ok(None),
            unmounted: Ok(()),
        });
    }
    modules.load(esp::EFIVARS_MODULE)?;
    sys::mount("efivarfs", efivars, "efivarfs", "")
        .map_err(|why| Error::VariablesUnmounted { why })?;
    let used = used(&Variables::at(efivars));
    // systemd mounts them again itself, with the options it chooses.
    let unmounted = sys::unmount(efivars).map_err(|why| Error::VariablesStillMounted { why });
    Ok(Mounted { used, unmounted })
}

/// The slot holding the system `root` names, as the devices of its system
/// partition and its verity partition: the drivers for whatever stores data
/// loaded until the disk the machine started from -- the one holding the
/// ESP systemd-boot names (`LoaderDevicePartUUID`) -- shows a slot whose
/// verity partition's top block hashes with the salt to the root hash, or
/// the patience is spent. The same build on another disk -- the medium it
/// was installed from, left in -- is never it: the system an update writes
/// beside is the one on the disk the machine started from (decision 0067).
/// Two on disks whose ESPs both carry the GUID the firmware names are
/// neither; where the firmware names no disk, the first slot that holds it
/// on any, said ([`atomos_init::verity::holding`]). The partitions carrying
/// the GUID, as each look reads the disks' tables, put in `seen` -- what the
/// trial of a start that fails reads its ESP by ([`trial_esp`]) -- and, of
/// the slot found, in it ([`Slot::carried`]).
pub(crate) fn slot_holding(
    modules: &Modules,
    root: &atomos_init::verity::Root,
    seen: &mut esp::Seen<PathBuf>,
) -> Result<Slot, Error> {
    use atomos_init::verity::Holding;
    // A variable that does not read is one that names no disk.
    let booted = booted_from(modules).ok().flatten();
    let mut kernel = Kernel::listening()?;
    let deadline = Instant::now() + PATIENCE;
    let mut loaded = BTreeSet::new();
    let machine = Path::new(MACHINE);
    let mut searched = Search::under(&machine.join("sys"), modules.families());
    let waited = arrival::awaited(&mut kernel, deadline, || {
        // USB storage the kernel holds (decision 0310) is admitted to be
        // looked through, before the drivers its interfaces need are
        // looked for.
        say_each(searched.admit());
        load_storage_drivers(machine, modules, &mut loaded)?;
        let mut found = Vec::new();
        let mut carriers = Vec::new();
        for disk in disks(machine) {
            let Some((entries, size)) = entries_on(machine, &disk) else {
                continue;
            };
            let carrier = booted.and_then(|esp| esp::partition_number(&entries, size, esp));
            if let Some(device) = carrier.and_then(|number| node(machine, &disk, number)) {
                carriers.push((disk.clone(), device));
            }
            let started_from = carrier.is_some();
            // A size no usize holds is none an entry has: no slot.
            let size = usize::try_from(size).unwrap_or_default();
            for (system, verity) in atomos_init::verity::slots(&entries, size) {
                let (Some(system), Some(verity)) =
                    (node(machine, &disk, system), node(machine, &disk, verity))
                else {
                    continue;
                };
                if tops(root, &verity)? {
                    found.push((
                        started_from,
                        Slot {
                            disk: disk.clone(),
                            system,
                            verity,
                            carried: esp::Carried {
                                own: None,
                                others: Vec::new(),
                            },
                        },
                    ));
                }
            }
        }
        *seen = esp::Seen::Looking(carriers.iter().map(|(_, device)| device.clone()).collect());
        let verified = |mut slot: Slot| {
            slot.carried = esp::carried(&slot.disk, carriers);
            *seen = esp::Seen::Verified(slot.carried.clone());
            say_each(searched.withdraw_all_but(&slot.system));
            slot
        };
        Ok(
            match atomos_init::verity::holding(found, booted.is_some()) {
                Holding::Found(slot) => ControlFlow::Break(verified(slot)),
                Holding::Unnamed(slot) => {
                    let slot = verified(slot);
                    crate::say(
                        atomos_journal::Priority::Warning,
                        &format!(
                            "atomos-init: the firmware does not say which disk the machine started \
                         from, and the system is on several: {} is started, as each holds what \
                         the root hash verifies; the machine has no ESP of its own mounted, and \
                         is not updated\n",
                            slot.system.display()
                        ),
                    );
                    ControlFlow::Break(slot)
                }
                Holding::Twice => return Err(Error::TwoDisks),
                Holding::Elsewhere => ControlFlow::Continue(true),
                Holding::Waiting => ControlFlow::Continue(false),
            },
        )
    })?;
    let waited = found(waited, "the system's slot", |slot| &slot.system);
    if waited.is_err() {
        // The patience spent: every disk there by now has shown itself.
        *seen = match std::mem::take(seen) {
            esp::Seen::Looking(carriers) => esp::Seen::Spent(carriers),
            other => other,
        };
    }
    match waited {
        Ok(slot) => Ok(slot),
        Err(true) => Err(Error::NotOnTheBootedDisk),
        Err(false) => Err(Error::NoSlot),
    }
}

/// The slot holding the system, found by [`slot_holding`]: the disk it is
/// on, the disk the machine started from, the devices of its system and
/// verity partitions, and the partitions carrying the GUID the firmware
/// names.
pub(crate) struct Slot {
    /// The disk, as the kernel names it in `/sys/block`: `sda`, `vda`.
    pub(crate) disk: String,
    /// The system partition's device.
    pub(crate) system: PathBuf,
    /// The verity partition's device.
    pub(crate) verity: PathBuf,
    /// The partitions carrying the GUID the firmware names, each as its
    /// device, as the look that found the slot read the disks' tables: the
    /// machine's ESP, the one on [`Slot::disk`], and every other, never
    /// mounted, read or written ([`esp::carried`]). None where the firmware
    /// names no disk.
    pub(crate) carried: esp::Carried<PathBuf>,
}

/// Each line of the search for the system said to the journal.
fn say_each(lines: Vec<(atomos_journal::Priority, String)>) {
    for (priority, line) in lines {
        crate::say(priority, &format!("atomos-init: {line}\n"));
    }
}

/// What a wait found, or what its last look left at the deadline; `what`
/// found where an announcement called for the look that found it said, at
/// its `device`: at which look, and how long after the announcement that
/// called for it -- the look's own time, a driver it loaded and the devices
/// that driver showed in it, to which a timer's tick would have added its
/// wait.
fn found<T, P>(waited: Waited<T, P>, what: &str, device: impl Fn(&T) -> &Path) -> Result<T, P> {
    match waited {
        Waited::Present(found) => Ok(found),
        Waited::Announced {
            found,
            looks,
            after,
        } => {
            crate::say(
                atomos_journal::Priority::Info,
                &format!(
                    "atomos-init: {what} is on {}, found at look {looks}, {} us after the \
                     announcement that called for it\n",
                    device(&found).display(),
                    after.as_micros()
                ),
            );
            Ok(found)
        }
        Waited::Expired(left) => Err(left),
    }
}

/// The driver of every device of storage, or of what hangs it off, on the
/// buses a disk can be behind, loaded once: a driver loaded makes more
/// devices appear -- a USB controller its sticks, a stick its disk -- which
/// the kernel announces.
fn load_storage_drivers(
    machine: &Path,
    modules: &Modules,
    loaded: &mut BTreeSet<String>,
) -> Result<(), Error> {
    for modalias in modaliases(machine) {
        if !esp::holds_storage(&modalias) {
            continue;
        }
        for module in modules.for_device(&modalias) {
            if loaded.insert(module.clone()) {
                modules.load(&module)?;
            }
        }
    }
    Ok(())
}

/// Whether the verity partition at `verity` is the one `root` was built
/// with: its top block, hashed with the salt by the kernel, the root hash.
/// A partition that cannot be read is no slot of it.
#[expect(
    clippy::disallowed_methods,
    reason = "PID 1 links the C library alone: the kernel's SHA-256 (decision 0039, CONTRIBUTING.md §13)"
)]
fn tops(root: &atomos_init::verity::Root, verity: &Path) -> Result<bool, Error> {
    let Ok(top) = root.top_of(verity) else {
        return Ok(false);
    };
    let digest = atomos_syscall::net::alg::sha256(&top).map_err(|why| Error::Unhashed { why })?;
    Ok(root.tops(&digest))
}

/// The root of the machine PID 1 runs on, under which the kernel shows its
/// devices (`sys/`) and their nodes (`dev/`): the readers of the disks take
/// it, so that a test's directory stands in for it.
pub(crate) const MACHINE: &str = "/";

/// The disks the kernel of `machine` shows, by name: not its loop, RAM and
/// compressed RAM devices, nor the device-mapper's.
fn disks(machine: &Path) -> Vec<String> {
    let Ok(listed) = std::fs::read_dir(machine.join("sys/block")) else {
        return Vec::new();
    };
    listed
        .flatten()
        .map(|disk| disk.file_name().to_string_lossy().into_owned())
        .filter(|name| {
            !["loop", "ram", "zram", "dm-"]
                .iter()
                .any(|kind| name.starts_with(kind))
        })
        .collect()
}

/// The device of the partition numbered `number` of `disk` of `machine`: a
/// directory of the disk's own, with its number in it -- `vda1`,
/// `nvme0n1p1`, `mmcblk0p1` -- whatever the naming.
fn node(machine: &Path, disk: &str, number: u32) -> Option<PathBuf> {
    let children = std::fs::read_dir(machine.join("sys/block").join(disk)).ok()?;
    children.flatten().find_map(|child| {
        std::fs::read_to_string(child.path().join("partition"))
            .is_ok_and(|partition| partition.trim() == number.to_string())
            .then(|| machine.join("dev").join(child.file_name()))
    })
}

/// The ESP whose names the trial of a start that failed reads, by what the
/// search for the slot saw of the partitions carrying the GUID the firmware
/// names ([`esp::Seen::for_the_trial`]), and what is said of it: the ESP
/// read, or why none is, naming each carrier left unread. None is read
/// before the search spent its patience: a GUID found on a disk is no
/// answer to which disk the machine started from (decision 0067, amended
/// 2026-12-31).
fn trial_esp(seen: &esp::Seen<PathBuf>) -> (Option<&Path>, String) {
    use esp::Unread;
    let named = |carriers: &[PathBuf]| {
        carriers
            .iter()
            .map(|carrier| carrier.display().to_string())
            .collect::<Vec<_>>()
            .join(" and ")
    };
    let carry = |carriers: &[PathBuf]| {
        if carriers.len() == 1 {
            ("carries", "is")
        } else {
            ("carry", "are")
        }
    };
    match seen.for_the_trial() {
        Ok(own) => {
            let said = if matches!(seen, esp::Seen::Verified(_)) {
                format!(
                    "atomos-init: the versions on {}, the ESP on the disk of the slot verified at \
                     this start, are read for the trial\n",
                    own.display()
                )
            } else {
                format!(
                    "atomos-init: no slot was verified within {} s; {} alone carries the GUID of \
                     the ESP the machine started from, and its versions are read for the trial\n",
                    PATIENCE.as_secs(),
                    own.display()
                )
            };
            (Some(own), said)
        }
        Err(Unread::Unlooked) => (
            None,
            "atomos-init: the start stopped before any disk was looked at for the system's slot, \
             so which disk the machine started from is not known: no ESP is read, and the version \
             is taken to have a try left\n"
                .to_owned(),
        ),
        Err(Unread::Looking([])) => (
            None,
            format!(
                "atomos-init: the search for the system's slot stopped before its {} s were spent, \
                 so which disk the machine started from is not known: no disk showed the GUID of \
                 its ESP yet, none is read, and the version is taken to have a try left\n",
                PATIENCE.as_secs()
            ),
        ),
        Err(Unread::Looking(carriers)) => {
            let (carry, are) = carry(carriers);
            (
                None,
                format!(
                    "atomos-init: the search for the system's slot stopped before its {} s were \
                     spent, so which disk the machine started from is not known: {} {carry} the \
                     GUID of its ESP and {are} not read, the machine's own disk perhaps still to \
                     show itself, and the version is taken to have a try left\n",
                    PATIENCE.as_secs(),
                    named(carriers)
                ),
            )
        }
        Err(Unread::NoneShown) => (
            None,
            format!(
                "atomos-init: no disk shows a partition with the GUID the firmware names ({}) \
                 within {} s, so the versions on the ESP are not read\n",
                Variable::LOADER_DEVICE_PART_UUID,
                PATIENCE.as_secs()
            ),
        ),
        Err(Unread::Several(carriers)) => (
            None,
            format!(
                "atomos-init: {} carry the GUID of the ESP the machine started from, and no slot \
                 was verified at this start to tell which disk it is: none is read\n",
                named(carriers)
            ),
        ),
        Err(Unread::NotOnTheStartedDisk([])) => (
            None,
            "atomos-init: the disk of the slot verified at this start carries no partition with \
             the GUID the firmware names, so no ESP is read\n"
                .to_owned(),
        ),
        Err(Unread::NotOnTheStartedDisk(others)) => {
            let (carry, are) = carry(others);
            (
                None,
                format!(
                    "atomos-init: the disk of the slot verified at this start carries no partition \
                     with the GUID the firmware names, so no ESP is read: {} {carry} it on another \
                     disk and {are} not read\n",
                    named(others)
                ),
            )
        }
    }
}

/// What PID 1 says, at warning, where partitions on other disks, `others`,
/// carry the GUID of the ESP the machine started from, `own`: each named
/// beside it, as never mounted, read or written -- a copy of the disk, or
/// a disk made to pass for it, the GUID being no secret. The journal's
/// catalogued message `esp-guid-on-another-disk`, its name at the head of
/// the text, as a line of the kernel's log carries it
/// ([`atomos_journal::message::init::INIT_ESP_GUID_ON_ANOTHER_DISK`]).
fn carried_twice(own: &Path, others: &[PathBuf]) -> String {
    let named: Vec<String> = others
        .iter()
        .map(|other| other.display().to_string())
        .collect();
    let (disk, carry, are) = if named.len() == 1 {
        ("another disk", "carries", "it is")
    } else {
        ("other disks", "carry", "they are")
    };
    format!(
        "atomos-init: [{}] {} on {disk} {carry} the GUID of the machine's ESP, {}, on the disk \
         of the slot verified at this start, too: {are} never mounted, read or written -- a copy \
         of the disk, or a disk made to pass for it\n",
        atomos_journal::message::init::INIT_ESP_GUID_ON_ANOTHER_DISK.id,
        named.join(", "),
        own.display(),
    )
}

/// The modalias of every device of `machine` on the buses a disk can be
/// behind.
fn modaliases(machine: &Path) -> Vec<String> {
    let mut found = Vec::new();
    for bus in ["pci", "virtio", "usb", "scsi", "mmc"] {
        let Ok(devices) = std::fs::read_dir(machine.join("sys/bus").join(bus).join("devices"))
        else {
            continue;
        };
        for device in devices.flatten() {
            if let Ok(modalias) = std::fs::read_to_string(device.path().join("modalias")) {
                found.push(modalias.trim().to_owned());
            }
        }
    }
    found
}

/// The entries of the disk's GPT, read off the disk itself, and how long
/// each is. The logical block is read here, not by `atomos-hardware`'s
/// `sysfs::sector_size`: PID 1 links none of the hardware reader, and a
/// block it misreads finds no table, which is all this asks.
fn entries_on(machine: &Path, disk: &str) -> Option<(Vec<u8>, u32)> {
    let block: u64 = std::fs::read_to_string(
        machine
            .join("sys/block")
            .join(disk)
            .join("queue/logical_block_size"),
    )
    .ok()?
    .trim()
    .parse()
    .ok()?;
    let mut device = std::fs::File::open(machine.join("dev").join(disk)).ok()?;
    let mut header = vec![0u8; usize::try_from(block).ok()?];
    device.seek(SeekFrom::Start(block)).ok()?;
    device.read_exact(&mut header).ok()?;
    let entries = atomos_init_interface::partition::entries(&header, block)?;
    let mut table = vec![0u8; usize::try_from(entries.length()).ok()?];
    device.seek(SeekFrom::Start(entries.at)).ok()?;
    device.read_exact(&mut table).ok()?;
    Some((table, entries.size))
}

/// The image's kernel modules: where they are, and what `depmod` said of
/// them, read by the one reader the build lays them by
/// ([`atomos_kernel_modules`]).
pub(crate) struct Modules {
    directory: PathBuf,
    tree: Tree,
}

impl Modules {
    /// The modules below `directory` and what its `modules.dep`,
    /// `modules.softdep` and `modules.alias` say of them: the image's, or
    /// the initramfs's own (decision 0061).
    pub(crate) fn of(directory: &Path) -> Result<Self, Error> {
        let read = |table: ModuleTable| {
            let path = directory.join(table.word());
            match std::fs::read_to_string(&path) {
                Ok(text) => Ok((path, text)),
                Err(why) => Err(Error::Unread { path, why }),
            }
        };
        let unformed = |path: PathBuf, error: &dyn std::error::Error| Error::Unformed {
            path,
            why: atomos_error::said(error),
        };
        let (path, text) = read(ModuleTable::Dependencies)?;
        let dependencies = dependencies::read(&text).map_err(|error| unformed(path, &error))?;
        let (path, text) = read(ModuleTable::SoftDependencies)?;
        let soft = soft::read(&text).map_err(|error| unformed(path, &error))?;
        let (path, text) = read(ModuleTable::Aliases)?;
        let aliases = aliases::read(&text).map_err(|error| unformed(path, &error))?;
        Ok(Self {
            tree: Tree::new(dependencies, soft, aliases, Builtin::default()),
            directory: directory.to_owned(),
        })
    }

    /// The drivers of the modules below the directory, by family, for the
    /// USB devices the search admits (decision 0310); a table the kernel
    /// does not have matches nothing.
    pub(crate) fn families(&self) -> Families {
        Families::read(&self.directory).unwrap_or_else(|error| {
            crate::say(
                atomos_journal::Priority::Warning,
                &format!(
                    "atomos-init: the kernel's tables of its modules in {} are not read, so no \
                     USB disk, hub or keyboard is admitted while the system is looked for: {}\n",
                    self.directory.display(),
                    atomos_error::said(&error)
                ),
            );
            Families::default()
        })
    }

    /// The modules whose aliases match a device's modalias.
    fn for_device(&self, modalias: &str) -> Vec<String> {
        self.tree
            .aliases()
            .modules(modalias)
            .into_iter()
            .map(ToString::to_string)
            .collect()
    }

    /// Every implementation of `hash` the modules hold, loaded before
    /// dm-verity takes its table, and what `atomos-init` says of them:
    /// [`atomos_init::verity::load_implementations`] over these modules'
    /// aliases.
    pub(crate) fn load_implementations(&self, hash: &str) -> (Priority, String) {
        atomos_init::verity::load_implementations(hash, self.tree.aliases(), |module| {
            self.load(module).map_err(|unloaded| unloaded.why)
        })
    }

    /// Load a module, in the order `modprobe` loads it: what it needs and
    /// what its soft dependency places around it. One built into the
    /// kernel is not in `modules.dep`, and is there already; one loaded
    /// already is too. One only a soft dependency places may refuse the
    /// machine, as modprobe lets it -- said, and passed over.
    pub(crate) fn load(&self, module: &str) -> Result<(), Unloaded> {
        let name = Name::new(module);
        for file in self.tree.load_order(&name) {
            match sys::load_module(&self.directory.join(&file.path)) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(why) if !self.tree.requires(&name, file) => crate::say(
                    Priority::Notice,
                    &format!(
                        "atomos-init: {} did not load, which only {module}'s soft dependency \
                         asks for, and {module} loads without it: {why}\n",
                        file.path
                    ),
                ),
                Err(why) => {
                    return Err(Unloaded {
                        file: file.path.clone(),
                        why,
                    });
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::os::unix::fs::FileExt as _;
    use std::path::{Path, PathBuf};

    use atomos_fat::edit::Editor;
    use atomos_fat::medium::{Medium, Source};
    use atomos_testkit::uevent::announcement;

    use super::{
        Booted, Error, Kernel, Modules, Priority, carried_twice, disks, each_forgotten, entries_on,
        esp, lost_said, made, modaliases, node, read_or_make, record_said, repairs, trial_esp,
    };

    /// The size of the ESP the tests make.
    const BYTES: u64 = 1 << 30;

    /// Verifies: REQ-BOOT-268. Technique: example, one other carrier and
    /// two. Oracle: the requirement, which has each device named beside the
    /// machine's ESP in the journal.
    #[test]
    fn a_second_carrier_of_the_esp_s_guid_is_named_beside_the_machine_s_esp() {
        assert_eq!(
            carried_twice(Path::new("/dev/sda1"), &[PathBuf::from("/dev/sdb1")]),
            "atomos-init: [esp-guid-on-another-disk] /dev/sdb1 on another disk carries the GUID \
             of the machine's ESP, /dev/sda1, on the disk of the slot verified at this start, \
             too: it is never mounted, read or written -- a copy of the disk, or a disk made to \
             pass for it\n"
        );
        assert_eq!(
            carried_twice(
                Path::new("/dev/vda1"),
                &[PathBuf::from("/dev/sdb1"), PathBuf::from("/dev/mmcblk0p1")]
            ),
            "atomos-init: [esp-guid-on-another-disk] /dev/sdb1, /dev/mmcblk0p1 on other disks \
             carry the GUID of the machine's ESP, /dev/vda1, on the disk of the slot verified at \
             this start, too: they are never mounted, read or written -- a copy of the disk, or \
             a disk made to pass for it\n"
        );
    }

    /// Verifies: REQ-BOOT-268. Technique: example. Oracle: the journal's
    /// one reader of an entry's identity (`atomos_journal::identity`), given
    /// the line as journald's reader of the kernel's log splits it -- the
    /// program's name before the first colon, the text after it -- by which
    /// the line is the catalogue's `esp-guid-on-another-disk` (decision
    /// 0256 as amended 2026-12-27).
    #[test]
    fn the_second_carrier_s_line_is_the_catalogue_s_message_as_the_journal_reads_it() {
        let line = carried_twice(Path::new("/dev/sda1"), &[PathBuf::from("/dev/sdb1")]);
        let (identifier, text) = line
            .trim_end()
            .split_once(": ")
            .expect("the program's name before its text");
        let read = atomos_journal::identity::Read {
            id: None,
            identifier: Some(identifier),
            text,
        };
        assert!(
            atomos_journal::identity::is(
                &read,
                &atomos_journal::message::init::INIT_ESP_GUID_ON_ANOTHER_DISK
            ),
            "{line}"
        );
    }

    /// Verifies: REQ-BOOT-268. Technique: equivalence partitioning of the
    /// trial of a failed start: with a slot verified at this start, and
    /// without one -- before the search for it spent its patience, after,
    /// and before any look. Oracle: the requirement, by which a carrier is
    /// read only where which disk the machine started from is known, and
    /// the line said of one not read names it (decision 0067 as amended
    /// 2026-12-31).
    #[test]
    fn a_failed_start_s_trial_reads_the_verified_slot_s_esp_and_names_any_it_does_not_read() {
        let device = |name: &str| PathBuf::from(format!("/dev/{name}"));
        // The ESP read, as its device, and what is said, of what `seen` is.
        let asked = |seen: &esp::Seen<PathBuf>| {
            let (own, said) = trial_esp(seen);
            (own.map(Path::to_owned), said)
        };
        // A slot verified: its disk's ESP read, the stick's never.
        let verified = esp::Seen::Verified(esp::Carried {
            own: Some(device("nvme0n1p1")),
            others: vec![device("sdb1")],
        });
        let (own, said) = asked(&verified);
        assert_eq!(own, Some(device("nvme0n1p1")));
        assert!(
            said.contains("/dev/nvme0n1p1") && !said.contains("sdb1"),
            "{said}"
        );
        // A slot verified on a disk carrying no ESP: the stick named, unread.
        let elsewhere = esp::Seen::Verified(esp::Carried {
            own: None,
            others: vec![device("sdb1")],
        });
        let (own, said) = asked(&elsewhere);
        assert_eq!(own, None);
        assert!(
            said.contains("/dev/sdb1") && said.contains("not read"),
            "{said}"
        );
        let (own, said) = asked(&esp::Seen::Verified(esp::Carried {
            own: None,
            others: vec![],
        }));
        assert_eq!(own, None);
        assert!(said.ends_with("so no ESP is read\n"), "{said}");
        // No slot verified, the search stopped before its patience was
        // spent: the lone stick it saw is named and not read.
        let (own, said) = asked(&esp::Seen::Looking(vec![device("sdb1")]));
        assert_eq!(own, None);
        assert!(
            said.contains("/dev/sdb1 carries the GUID of its ESP and is not read"),
            "{said}"
        );
        let (own, said) = asked(&esp::Seen::Looking(vec![]));
        assert_eq!(own, None);
        assert!(said.contains("none is read"), "{said}");
        // No slot verified, the patience spent: the one carrier read, of
        // two none, each named.
        let (own, said) = asked(&esp::Seen::Spent(vec![device("sda1")]));
        assert_eq!(own, Some(device("sda1")));
        assert!(said.contains("/dev/sda1 alone carries"), "{said}");
        let (own, said) = asked(&esp::Seen::Spent(vec![device("nvme0n1p1"), device("sda1")]));
        assert_eq!(own, None);
        assert!(
            said.contains("/dev/nvme0n1p1 and /dev/sda1 carry the GUID")
                && said.contains("none is read"),
            "{said}"
        );
        let (own, said) = asked(&esp::Seen::Spent(vec![]));
        assert_eq!(own, None);
        assert!(said.contains("no disk shows"), "{said}");
        // No look at all.
        let (own, said) = asked(&esp::Seen::Unlooked);
        assert_eq!(own, None);
        assert!(said.contains("before any disk was looked at"), "{said}");
    }

    /// The most a test reads of a file on a volume it made itself: FAT's
    /// largest, as the test knows every file there.
    const WHOLE: u32 = u32::MAX;

    /// An ESP at `path` made by atomos's own writer, holding the machine's
    /// ID, open to read and write.
    fn an_esp(path: &Path) -> File {
        let volume = atomos_fat::write::write(
            &[atomos_fat::write::File {
                path: esp::ID_FILE,
                contents: b"0123456789abcdef0123456789abcdef\n",
            }],
            atomos_fat::write::Layout {
                hidden: 0,
                sectors: u32::try_from(BYTES / 512).expect("sectors"),
                sector: atomos_fat::boot::Sector::Bytes512,
            },
            &atomos_fat::write::Format::ESP,
        )
        .expect("a volume");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .expect("opened");
        for piece in &volume.pieces {
            file.write_all_at(&piece.bytes, piece.at).expect("written");
        }
        file
    }

    /// The entry of the first file `wanted` is pointed at the chain of the
    /// file `bytes` long, its length set, as a rename cut short leaves it;
    /// where `alone`, the pieces of its long name are given back, as a cut
    /// power can leave them: the name it has now, as a directory lists it.
    fn on_the_uki_s_chain(
        file: &File,
        wanted: &dyn Fn(&[u8; 32]) -> bool,
        bytes: u32,
        alone: bool,
    ) -> String {
        let mut head = vec![0u8; 64 << 20];
        file.read_exact_at(&mut head, 0).expect("read");
        let entries = head.as_chunks::<32>().0;
        let uki = entries
            .iter()
            .position(|entry| entry[28..32] == bytes.to_le_bytes() && entry[11] != 0x0F)
            .expect("the UKI");
        let at = entries.iter().position(wanted).expect("there");
        let mut entry = entries[at];
        entry[20..22].copy_from_slice(&entries[uki][20..22]);
        entry[26..32].copy_from_slice(&entries[uki][26..32]);
        file.write_all_at(&entry, at as u64 * 32).expect("written");
        if alone {
            for piece in (0..at)
                .rev()
                .take_while(|piece| entries[*piece][11] == 0x0F)
            {
                file.write_all_at(&[0xE5], piece as u64 * 32)
                    .expect("given back");
            }
        }
        let text = |part: &[u8]| String::from_utf8_lossy(part).trim_end().to_owned();
        format!("{}.{}", text(&entry[..8]), text(&entry[8..11]))
    }

    #[test]
    fn names_a_cut_power_left_on_one_chain_are_one_before_the_esp_is_mounted() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-init-repaired-")
            .tempdir()
            .expect("a directory of the test's own");
        let path = temporary.path().join("esp.img");
        let none = esp::Started::default();
        // Not a volume yet: said, and nothing written.
        std::fs::File::create(&path)
            .and_then(|file| file.set_len(BYTES))
            .expect("sized");
        assert!(repairs(&path, &none).is_err());
        let file = an_esp(&path);
        // No directory of UKIs: nothing to repair.
        let done = repairs(&path, &none).expect("looked at");
        assert!(done.forgot.is_empty() && done.left.is_empty());
        let (first, second) = (vec![0xA5; 9_000], vec![0x5A; 9_100]);
        let placed = ["EFI/ATOMOS/atomos_1.efi", "EFI/ATOMOS/atomos_2.efi"];
        let staged = ["EFI/ATOMOS/1999123100.new", "EFI/ATOMOS/20261213t1200z.new"];
        {
            let mut esp = Editor::open(&file, 0, BYTES).expect("FAT32");
            esp.put(placed[0], &first).expect("put");
            esp.put(placed[1], &second).expect("put");
            esp.put(staged[0], b"").expect("put");
            esp.put(staged[1], b"").expect("put");
        }
        // Each staged name on its UKI's chain, its long name's pieces given
        // back and its alias left alone: a stray's that names no version,
        // and a version's.
        let short = on_the_uki_s_chain(&file, &|entry| &entry[..11] == b"199912~1NEW", 9_000, true);
        let alias = on_the_uki_s_chain(
            &file,
            &|entry| entry[8..11] == *b"NEW" && entry[11] != 0x0F && entry[..8] != *b"199912~1",
            9_100,
            true,
        );
        assert!(alias.contains('~'), "{alias}");
        let done = repairs(&path, &none).expect("repaired");
        assert_eq!(
            done.forgot,
            [format!("EFI/ATOMOS/{short}"), format!("EFI/ATOMOS/{alias}")]
        );
        assert!(done.left.is_empty());
        let esp = Editor::open(&file, 0, BYTES).expect("FAT32");
        assert_eq!(esp.file(placed[0], WHOLE).expect("read"), Some(first));
        assert_eq!(esp.file(placed[1], WHOLE).expect("read"), Some(second));
        assert_eq!(esp.file(staged[0], WHOLE).expect("read"), None);
        // Again: nothing.
        let done = repairs(&path, &none).expect("looked at");
        assert!(done.forgot.is_empty() && done.strays.is_empty() && done.left.is_empty());
        // A staged UKI alone on its clusters under its alias, its long name
        // lost: taken away, its clusters given back.
        let in_use = |file: &File| Editor::open(file, 0, BYTES).expect("FAT32").in_use();
        let before = in_use(&file);
        Editor::open(&file, 0, BYTES)
            .expect("FAT32")
            .put("EFI/ATOMOS/20261214t0000z.new", &[7; 5_000])
            .expect("put");
        let stray = on_the_uki_s_chain(
            &file,
            &|entry| entry[8..11] == *b"NEW" && entry[11] != 0x0F && entry[0] != 0xE5,
            5_000,
            true,
        );
        let done = repairs(&path, &none).expect("repaired");
        assert_eq!(done.strays, [format!("EFI/ATOMOS/{stray}")]);
        assert!(done.forgot.is_empty() && done.left.is_empty());
        assert_eq!(in_use(&file), before);
        // A version's system entry under two counts, systemd-boot's rename
        // cut short: the name with fewer tries kept, the other forgotten,
        // the entry's text whole under it.
        let text = vec![b'e'; 3_000];
        {
            let mut esp = Editor::open(&file, 0, BYTES).expect("FAT32");
            esp.put("loader/entries/atomos_1+3-0.conf", &text)
                .expect("put");
            esp.put("loader/entries/atomos_1+2-1.conf", b"")
                .expect("put");
        }
        on_the_uki_s_chain(
            &file,
            &|entry| entry[8..11] == *b"CON" && entry[11] != 0x0F && entry[28..32] == [0; 4],
            3_000,
            false,
        );
        let done = repairs(&path, &none).expect("repaired");
        assert_eq!(done.forgot, ["loader/entries/atomos_1+3-0.conf"]);
        assert!(done.strays.is_empty() && done.left.is_empty());
        let esp = Editor::open(&file, 0, BYTES).expect("FAT32");
        assert_eq!(
            esp.file("loader/entries/atomos_1+2-1.conf", WHOLE)
                .expect("read"),
            Some(text)
        );
    }

    /// Verifies: an install's staged entry a cut left alone in
    /// `loader/entries/` -- the UKI renamed in place, the entry not yet -- is
    /// taken away before the ESP is mounted, and nothing else (setupentry
    /// review, finding 5: the update refuses to write beside a stray for
    /// ever). Technique: scenario on a FAT32 volume. Oracle: specification.
    #[test]
    fn an_install_s_staged_entry_a_cut_left_is_taken_away_before_the_esp_is_mounted() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-init-staged-")
            .tempdir()
            .expect("a directory of the test's own");
        let path = temporary.path().join("esp.img");
        std::fs::File::create(&path)
            .and_then(|file| file.set_len(BYTES))
            .expect("sized");
        let file = an_esp(&path);
        let running = b"title atomos, the version is 1\nefi /EFI/ATOMOS/atomos_1.efi\n";
        let kept = [
            ("EFI/ATOMOS/atomos_1.efi", &b"MZ, the running version"[..]),
            ("EFI/ATOMOS/atomos_2.efi", &b"MZ, renamed in place"[..]),
            ("loader/entries/atomos_1.conf", &running[..]),
        ];
        {
            let mut esp = Editor::open(&file, 0, BYTES).expect("FAT32");
            for (name, bytes) in kept {
                esp.put(name, bytes).expect("put");
            }
            esp.put(
                "loader/entries/SYSTEM.NEW",
                b"title atomos, the version is 2\n",
            )
            .expect("put");
        }
        let in_use = |file: &File| Editor::open(file, 0, BYTES).expect("FAT32").in_use();
        let done = repairs(&path, &esp::Started::default()).expect("repaired");
        assert_eq!(done.strays, ["loader/entries/SYSTEM.NEW"]);
        assert!(done.forgot.is_empty() && done.left.is_empty());
        let esp = Editor::open(&file, 0, BYTES).expect("FAT32");
        assert_eq!(
            esp.file("loader/entries/SYSTEM.NEW", WHOLE).expect("read"),
            None
        );
        for (name, bytes) in kept {
            assert_eq!(esp.file(name, WHOLE).expect("read").as_deref(), Some(bytes));
        }
        // Again: nothing.
        let before = in_use(&file);
        let done = repairs(&path, &esp::Started::default()).expect("looked at");
        assert!(done.forgot.is_empty() && done.strays.is_empty() && done.left.is_empty());
        assert_eq!(in_use(&file), before);
    }

    /// A disk that is read and never written: every write refused.
    struct Unwritable<'f>(&'f File);

    impl Source for Unwritable<'_> {
        fn load(&self, bytes: &mut [u8], at: u64) -> std::io::Result<()> {
            self.0.load(bytes, at)
        }
    }

    impl Medium for Unwritable<'_> {
        fn store(&self, _: &[u8], _: u64) -> std::io::Result<()> {
            Err(std::io::ErrorKind::PermissionDenied.into())
        }

        fn settled(&self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_name_that_cannot_be_forgotten_is_said_and_keeps_no_other_set_from_it() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-init-unforgotten-")
            .tempdir()
            .expect("a directory of the test's own");
        let path = temporary.path().join("esp.img");
        std::fs::File::create(&path)
            .and_then(|file| file.set_len(BYTES))
            .expect("sized");
        let file = an_esp(&path);
        {
            let mut esp = Editor::open(&file, 0, BYTES).expect("FAT32");
            esp.put("EFI/ATOMOS/atomos_1.efi", &[1; 9_000])
                .expect("put");
            esp.put("EFI/ATOMOS/atomos_2.efi", &[2; 9_100])
                .expect("put");
            esp.put("EFI/ATOMOS/1999123100.new", b"").expect("put");
            esp.put("EFI/ATOMOS/1999123101.new", b"").expect("put");
        }
        // Each an alias whose long name a cut power lost.
        on_the_uki_s_chain(&file, &|entry| &entry[..11] == b"199912~1NEW", 9_000, true);
        on_the_uki_s_chain(&file, &|entry| &entry[..11] == b"199912~2NEW", 9_100, true);
        let disk = Unwritable(&file);
        let mut volume = Editor::open(&disk, 0, BYTES).expect("FAT32");
        let sharing = volume.sharing(esp::BOOT_IMAGES).expect("listed");
        assert_eq!(sharing.len(), 2);
        let done = each_forgotten(
            &mut volume,
            esp::BOOT_IMAGES,
            &sharing,
            &esp::Started::default(),
        );
        assert_eq!(done.forgot, Vec::<String>::new());
        let left: Vec<&str> = done.left.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(
            left,
            ["EFI/ATOMOS/199912~1.NEW", "EFI/ATOMOS/199912~2.NEW"],
            "each set tried"
        );
        assert!(matches!(done.left[0].1, atomos_fat::edit::Error::Io(_)));
    }

    #[test]
    fn the_implementations_of_the_hash_are_loaded_from_the_modules_the_initramfs_carries() {
        // The lines of Debian's 6.12 for the module that implements SHA-256
        // with the processor's instructions beside the generic one, built
        // in: its file is not there, so the kernel is never asked, and the
        // refusal is said, as one the kernel made would be.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-init-implementations-")
            .tempdir()
            .expect("a directory of the test's own");
        let directory = temporary.path();
        std::fs::write(
            directory.join("modules.dep"),
            "kernel/arch/x86/crypto/sha256-ssse3.ko.xz:\n",
        )
        .expect("modules.dep");
        std::fs::write(
            directory.join("modules.softdep"),
            "# Soft dependencies extracted from modules themselves.\n",
        )
        .expect("modules.softdep");
        std::fs::write(
            directory.join("modules.alias"),
            "alias crypto-sha256 sha256_ssse3\n\
             alias cpu:type:x86,ven*fam*mod*:feature:*013D* sha256_ssse3\n",
        )
        .expect("modules.alias");
        let modules = Modules::of(directory).expect("read");
        let (priority, said) = modules.load_implementations(atomos_init::verity::HASH);
        assert_eq!(priority, Priority::Warning);
        assert!(
            said.ends_with(&format!(
                "sha256_ssse3: {}",
                std::io::Error::from(atomos_syscall_process::Errno::NOENT)
            )),
            "{said}"
        );
    }

    /// Verifies: REQ-FILE-1, REQ-FILE-6. Technique: example-based -- the
    /// ID written where none is, and where another start laid one between
    /// this one's read and its write. Oracle: specification -- a name taken
    /// meanwhile is refused and the other's ID read as the machine's, its
    /// file untouched; never an error that stops PID 1.
    #[test]
    fn an_id_another_start_laid_meanwhile_is_the_machine_s() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-init-machine-id-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        let file = at.join(esp::ID_FILE);
        std::fs::create_dir_all(file.parent().expect("its directory")).expect("made");
        let kept = atomos_syscall_process::kept::Directory::on_esp(at).expect("atomos's directory");
        let ours = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            made(&kept, &file, ours).expect("made"),
            (ours.to_owned(), true)
        );
        assert_eq!(
            std::fs::read(&file).expect("laid"),
            format!("{ours}\n").as_bytes()
        );
        let theirs = "fedcba9876543210fedcba9876543210";
        assert_eq!(
            made(&kept, &file, theirs).expect("the one laid, read"),
            (ours.to_owned(), false)
        );
        assert_eq!(
            std::fs::read(&file).expect("kept"),
            format!("{ours}\n").as_bytes()
        );
    }

    /// Verifies: REQ-FILE-1. Technique: fault injection -- a crash before
    /// each step of the ID's write, staged under a name of its own as on
    /// the ESP's FAT, through the replacement's `fault-injection`; and the
    /// in-place write it replaces, cut after its first byte, as the breaker.
    /// Oracle: the invariant -- the boot after reads the whole ID the first
    /// laid, or makes one where none was laid, never a file that is no ID;
    /// a file beside it is a whole ID under the ESP's prefix, which PID 1
    /// forgets before the next mount.
    #[test]
    fn a_power_cut_while_the_id_is_made_leaves_no_id_or_the_whole_one() {
        use atomos_syscall_process::replacement::{Step, injected};
        for step in Step::ALL {
            let temporary = tempfile::Builder::new()
                .prefix("atomos-init-machine-id-")
                .tempdir()
                .expect("a directory of the test's own");
            let at = temporary.path();
            let staging = injected::unnamed_files_refused();
            let crash = injected::crash_before(step);
            let first = read_or_make(at);
            drop((crash, staging));
            let case = format!("a crash before {step:?}");
            assert_eq!(first.is_err(), step != Step::Link, "{case}");
            let laid = std::fs::read(at.join(esp::ID_FILE)).ok();
            let (id, made) = read_or_make(at).expect("the next boot's ID");
            match laid {
                Some(laid) => {
                    assert_eq!(esp::machine_id(&laid), Some(id), "{case}");
                    assert!(!made, "{case}");
                }
                None => assert!(made, "{case}"),
            }
            let directory = at.join(esp::ID_FILE);
            let directory = directory.parent().expect("its directory");
            for entry in std::fs::read_dir(directory).expect("listed") {
                let name = entry.expect("an entry").file_name();
                let name = name.to_string_lossy();
                if name != "MACHINE.ID" {
                    assert!(esp::staged(&name), "{case}: {name}");
                    let left = std::fs::read(directory.join(&*name)).expect("read");
                    assert!(esp::machine_id(&left).is_some(), "{case}: a whole ID");
                }
            }
        }
        // The breaker: what the write in place left where the power went
        // after its first byte, which every boot after refuses.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-init-machine-id-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        let file = at.join(esp::ID_FILE);
        std::fs::create_dir_all(file.parent().expect("its directory")).expect("made");
        std::fs::write(&file, b"5").expect("cut after a byte");
        assert!(matches!(read_or_make(at), Err(Error::NotAnId { .. })));
    }

    /// The entry written under `renamed`, a name of its own in
    /// [`esp::ENTRIES`], on the chain of the entry there `length` bytes long
    /// and its long name's pieces lost, as a rename cut short and a cut
    /// power leave it: its alias's path, as the directory lists it.
    fn an_entry_s_rename_cut_short(file: &File, renamed: &str, length: usize) -> String {
        atomos_fat::edit::Editor::open(file, 0, BYTES)
            .expect("FAT32")
            .put(renamed, b"x")
            .expect("put");
        on_the_uki_s_chain(
            file,
            // Its alias: no extension, one byte long until pointed at the
            // entry's chain.
            &|entry| {
                entry[..7] == *b"ATOMOS~"
                    && entry[8..11] == *b"   "
                    && entry[11] & 0x10 == 0
                    && entry[11] != 0x0F
                    && entry[28..32] == 1u32.to_le_bytes()
            },
            u32::try_from(length).expect("small"),
            true,
        );
        atomos_fat::edit::Editor::open(file, 0, BYTES)
            .expect("FAT32")
            .names(esp::ENTRIES)
            .expect("listed")
            .into_iter()
            .find(|name| !name.contains('.'))
            .map(|name| format!("{}/{name}", esp::ENTRIES))
            .expect("its alias alone")
    }

    /// Verifies: REQ-FILE-1. Technique: error guessing -- atomos's own
    /// directory on the ESP a file, which no kept place's handle opens.
    /// Oracle: specification -- the ID unread and said with its path,
    /// nothing written.
    #[test]
    fn an_esp_whose_atomos_directory_is_a_file_has_its_id_unread() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-init-machine-id-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        std::fs::create_dir_all(at.join("EFI")).expect("made");
        std::fs::write(at.join(esp::DIRECTORY), b"a file").expect("written");
        let refused = read_or_make(at).expect_err("no directory");
        assert!(
            matches!(&refused, Error::Unread { path, .. } if *path == at.join(esp::ID_FILE)),
            "{refused:?}"
        );
        assert_eq!(
            std::fs::read(at.join(esp::DIRECTORY)).expect("kept"),
            b"a file"
        );
    }

    /// A write a stop left where else the machine writes -- the brake's
    /// ledger's tree beneath atomos's directory -- and a name of the same
    /// form in a directory the machine does not write, which stays: their
    /// paths.
    fn left_beneath_and_elsewhere(file: &File) -> (String, String) {
        let deep = format!(
            "{}/brake/tile/0/{}deep",
            esp::DIRECTORY,
            esp::STAGING_PREFIX
        );
        let foreign = format!("EFI/other/{}foreign", esp::STAGING_PREFIX);
        let mut esp = atomos_fat::edit::Editor::open(file, 0, BYTES).expect("FAT32");
        for path in [&deep, &foreign] {
            esp.put(path, b"left").expect("put");
        }
        (deep, foreign)
    }

    /// What [`left_beneath_and_elsewhere`] left, once repaired: nothing in
    /// the brake's ledger's tree, and the name in a directory the machine
    /// does not write, `foreign`, as it was.
    fn forgotten_beneath_and_left_elsewhere(esp: &atomos_fat::edit::Editor<'_>, foreign: &str) {
        assert_eq!(
            esp.names(&format!("{}/brake/tile/0", esp::DIRECTORY))
                .expect("listed"),
            Vec::<String>::new()
        );
        assert_eq!(
            esp.file(foreign, WHOLE).expect("read"),
            Some(b"left".to_vec()),
            "a directory the machine does not write is left as it is"
        );
    }

    /// Verifies: REQ-FILE-1, REQ-FILE-6. Technique: fault injection on the
    /// volume -- the two states a stopped write leaves in atomos's own
    /// directory and in the entries' on FAT: its name of its own on the
    /// clusters of the name it was given (a rename cut short; in the
    /// entries', its alias alone, the long name's pieces lost too), and
    /// alone on its own; and one alone in the brake's ledger's tree beneath
    /// atomos's directory. Oracle: the invariant -- each forgotten before
    /// the mount, the ID and the version's entry read whole, the clusters of
    /// the ones alone given back, none of the others', and a name of the
    /// form elsewhere left.
    #[test]
    fn a_write_a_stop_left_in_atomos_s_directories_is_forgotten_before_the_esp_is_mounted() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-init-staged-")
            .tempdir()
            .expect("a directory of the test's own");
        let path = temporary.path().join("esp.img");
        let none = esp::Started::default();
        std::fs::File::create(&path)
            .and_then(|file| file.set_len(BYTES))
            .expect("sized");
        // The volume holds the machine's ID already.
        let file = an_esp(&path);
        let id = b"0123456789abcdef0123456789abcdef\n";
        let pair = format!("{}/{}0123456789abcdef", esp::DIRECTORY, esp::STAGING_PREFIX);
        let alone = format!("{}/{}fedcba9876543210", esp::DIRECTORY, esp::STAGING_PREFIX);
        // An entry's write cut short before its name was given, alone,
        // and one cut short in its rename, on the chain of the version's
        // entry it became, the pieces of its long name lost.
        let entry = format!("{}/{}0011223344556677", esp::ENTRIES, esp::STAGING_PREFIX);
        let renamed = format!("{}/{}8899aabbccddeeff", esp::ENTRIES, esp::STAGING_PREFIX);
        let system = format!("{}/atomos_20261213t1200z.conf", esp::ENTRIES);
        let text = b"title atomos\nversion 1\n";
        let in_use = |file: &File| {
            atomos_fat::edit::Editor::open(file, 0, BYTES)
                .expect("FAT32")
                .in_use()
        };
        {
            let mut esp = atomos_fat::edit::Editor::open(&file, 0, BYTES).expect("FAT32");
            esp.put(&pair, b"").expect("put");
            esp.put(&system, text).expect("put");
        }
        // The pair's name of its own on the ID's chain, as a rename cut short
        // leaves it.
        on_the_uki_s_chain(
            &file,
            // The short alias beside the pair's long name: a file's (no
            // directory bit, no long-name piece), with no extension, which
            // the UKI's alias and the directory's own entry each lack.
            &|entry| {
                entry[..7] == *b"ATOMOS~"
                    && entry[8..11] == *b"   "
                    && entry[11] & 0x10 == 0
                    && entry[11] != 0x0F
            },
            33,
            false,
        );
        let alias = an_entry_s_rename_cut_short(&file, &renamed, text.len());
        let (deep, foreign) = left_beneath_and_elsewhere(&file);
        let before = in_use(&file);
        atomos_fat::edit::Editor::open(&file, 0, BYTES)
            .expect("FAT32")
            .put(&alone, &[7; 5_000])
            .expect("put");
        atomos_fat::edit::Editor::open(&file, 0, BYTES)
            .expect("FAT32")
            .put(&entry, b"title atomos\n")
            .expect("put");
        let listed = atomos_fat::edit::Editor::open(&file, 0, BYTES)
            .expect("FAT32")
            .names(esp::DIRECTORY)
            .expect("listed");
        let done = repairs(&path, &none).expect("repaired");
        let mut staged = done.staged.clone();
        staged.sort();
        let mut wanted = [
            pair.clone(),
            alone.clone(),
            entry.clone(),
            alias,
            deep.clone(),
        ];
        wanted.sort();
        assert_eq!(
            staged, wanted,
            "listed {listed:?}, not forgotten {:?}",
            done.unforgotten
        );
        assert!(done.unforgotten.is_empty() && done.forgot.is_empty() && done.strays.is_empty());
        let esp = atomos_fat::edit::Editor::open(&file, 0, BYTES).expect("FAT32");
        assert_eq!(
            esp.file(esp::ID_FILE, WHOLE).expect("read"),
            Some(id.to_vec())
        );
        let names = esp.names(esp::DIRECTORY).expect("listed");
        assert!(
            names.len() == 1 && names[0].eq_ignore_ascii_case("machine.id"),
            "{names:?}"
        );
        assert_eq!(
            esp.names(esp::ENTRIES).expect("listed"),
            ["atomos_20261213t1200z.conf"]
        );
        // The version's entry whole: the alias's clusters were its own.
        assert_eq!(esp.file(&system, WHOLE).expect("read"), Some(text.to_vec()));
        forgotten_beneath_and_left_elsewhere(&esp, &foreign);
        assert_eq!(
            in_use(&file),
            before - 1,
            "the clusters of the ones alone and the one beneath given back"
        );
        // Again: nothing.
        let done = repairs(&path, &none).expect("looked at");
        assert!(done.staged.is_empty() && done.unforgotten.is_empty());
    }

    #[test]
    fn an_id_is_made_where_there_is_none_read_after_and_a_file_that_is_no_id_left_as_it_is() {
        // Q-130 on an ESP's directory: none there, one made and written
        // whole, which the next read finds; a file that is no machine ID
        // refused and left as it is -- and, where the ESP it is on cannot
        // be let go of either, both said, the first cause first.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-init-machine-id-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        let file = at.join(esp::ID_FILE);
        let (made, fresh) = read_or_make(at).expect("made");
        assert!(fresh, "an ID was found where there was none");
        assert_eq!(
            esp::machine_id(&std::fs::read(&file).expect("written")),
            Some(made.clone())
        );
        assert_eq!(read_or_make(at).expect("read"), (made, false));

        std::fs::write(&file, b"not a machine ID\n").expect("written");
        let refused = read_or_make(at).expect_err("no ID");
        assert!(matches!(refused, Error::NotAnId { .. }), "{refused:?}");
        assert_eq!(
            std::fs::read(&file).expect("there"),
            b"not a machine ID\n",
            "the file was changed"
        );
        let held = Error::StillMounted {
            partition: "/dev/vda1".into(),
            unkept: Box::new(refused),
            why: std::io::Error::from_raw_os_error(16),
        };
        assert_eq!(
            atomos_error::said(&held),
            format!(
                "{} is not a machine ID, and is left as it is; and /dev/vda1 stays at /efi, as \
                 unmounting it failed: Device or resource busy (os error 16)",
                file.display()
            )
        );
    }

    /// Verifies: D-20261225-0413-3. Technique: state transition of the
    /// ESP (no ID and no pool recorded, a pool's record cut before its
    /// line ended, a pool recorded; then the ID there). Oracle: the brief of
    /// madeonce, item 4 -- where the ESP's pools record names a pool, an
    /// absent `machine.id` is a loss: no new ID written, said as an error
    /// with the ways back; a first start's ID made once.
    #[test]
    fn an_id_lost_on_the_esp_of_a_machine_that_ran_is_said_and_never_made_again() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-init-machine-id-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        let file = at.join(esp::ID_FILE);
        let record = at.join(esp::POOLS_FILE);
        std::fs::create_dir_all(record.parent().expect("a directory")).expect("made");
        // A record a crash cut before its line ended records no pool: the
        // first start's ID is made.
        std::fs::write(&record, b"data 1234").expect("written");
        let (id, fresh) = read_or_make(at).expect("made");
        assert!(fresh);
        // A pool recorded, and the ID gone: lost, nothing written.
        std::fs::write(&record, b"data 1234\n").expect("written");
        std::fs::remove_file(&file).expect("the ID lost");
        let lost = read_or_make(at).expect_err("lost");
        assert!(matches!(lost, Error::Lost { .. }), "{lost:?}");
        assert!(!file.exists(), "no ID made in its place");
        assert_eq!(std::fs::read(&record).expect("there"), b"data 1234\n");
        let said = lost_said(
            &lost,
            &Booted {
                partition: "/dev/vda1".to_owned(),
            },
        );
        let back = format!("Put the machine's ID back as {} on /dev/vda1", esp::ID_FILE);
        for needle in [
            "the machine ID is lost: ",
            "is not there, and ",
            "names a pool this machine created, so it ran before",
            "no new one is written in its place",
            "This boot runs on an ID systemd makes for it alone",
            "no pool is imported",
            "DHCP requests keep the identifier made of its card's address",
            "a device of a class, named of its ID, is named anew at each start",
            back.as_str(),
            "from another disk of its boot set",
        ] {
            assert!(said.contains(needle), "{needle}: {said}");
        }
        // Put back: read, as before.
        std::fs::write(&file, format!("{id}\n")).expect("put back");
        assert_eq!(read_or_make(at).expect("read"), (id, false));
        // A record that cannot be read is said, never taken for none.
        std::fs::remove_file(&file).expect("the ID lost");
        std::fs::remove_file(&record).expect("removed");
        std::fs::create_dir(&record).expect("a directory in its place");
        let unread = read_or_make(at).expect_err("unread");
        assert!(matches!(unread, Error::Unread { .. }), "{unread:?}");
        assert!(!file.exists());
    }

    /// Verifies: REQ-BOOT-74. Technique: property. Oracle: specification.
    /// Two machines' IDs, made where there was none, are two -- each drawn
    /// from the kernel's randomness -- and each a machine ID; a draw the
    /// kernel refused is said with its answer.
    #[test]
    fn two_ids_made_are_two_and_a_refused_draw_is_said() {
        let made = || {
            let temporary = tempfile::Builder::new()
                .prefix("atomos-init-machine-id-")
                .tempdir()
                .expect("a directory of the test's own");
            let (id, fresh) = read_or_make(temporary.path()).expect("made");
            assert!(fresh, "an ID was found where there was none");
            assert_eq!(esp::machine_id(id.as_bytes()), Some(id.clone()));
            id
        };
        assert_ne!(made(), made());
        let refused = Error::Undrawn {
            why: atomos_syscall_process::Errno::NOSYS,
        };
        assert_eq!(
            atomos_error::said(&refused),
            format!(
                "drawing the kernel's randomness: {}",
                std::io::Error::from(atomos_syscall_process::Errno::NOSYS)
            )
        );
    }

    /// The kernel's announcements played on a socket pair: what the test
    /// sends, and what PID 1 hears.
    fn played() -> (std::os::unix::net::UnixDatagram, Kernel) {
        let (sent, heard) = std::os::unix::net::UnixDatagram::pair().expect("a pair");
        heard.set_nonblocking(true).expect("not waiting");
        (sent, Kernel::over(heard.into()))
    }

    #[test]
    fn a_disk_announced_during_the_wait_is_looked_for_at_once() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Instant;

        use atomos_testkit::timeout::Timeout;

        let (sent, mut kernel) = played();
        let there = Arc::new(AtomicBool::new(false));
        let (looked, first) = std::sync::mpsc::channel();
        let plugged = {
            let there = Arc::clone(&there);
            std::thread::spawn(move || {
                // Once the first look found nothing: what a look does not
                // wait for comes first, and is passed over; then the disk,
                // there before it is announced, as the kernel adds one.
                first.recv().expect("the first look");
                sent.send(&announcement("add", "/devices/virtual/net/lo", "net", &[]))
                    .expect("sent");
                there.store(true, Ordering::SeqCst);
                sent.send(&announcement(
                    "add",
                    "/devices/virtual/block/vdb",
                    "block",
                    &[],
                ))
                .expect("sent");
                sent
            })
        };
        let start = Instant::now();
        let deadline = start + Timeout::Answer.duration();
        let waited = atomos_init::arrival::awaited(&mut kernel, deadline, || {
            let _ = looked.send(());
            Ok::<_, Error>(if there.load(Ordering::SeqCst) {
                std::ops::ControlFlow::Break("vdb")
            } else {
                std::ops::ControlFlow::Continue(())
            })
        });
        let sent = plugged.join().expect("the test's thread");
        // Found at the second look -- the first, and the one the disk's
        // announcement called for: the network's called for none -- before
        // the deadline, which would have ended it `Expired`.
        assert!(
            matches!(
                waited,
                Ok(atomos_init::arrival::Waited::Announced {
                    found: "vdb",
                    looks: 2,
                    ..
                })
            ),
            "{waited:?}"
        );
        drop(sent);
    }

    #[test]
    fn a_disk_never_announced_is_waited_for_until_the_deadline_and_no_longer() {
        use std::time::{Duration, Instant};

        use atomos_init::arrival::Announcements as _;

        let (sent, mut kernel) = played();
        let start = Instant::now();
        let deadline = start + Duration::from_millis(200);
        sent.send(&announcement(
            "change",
            "/devices/LNXSYSTM:00/AC",
            "power_supply",
            &[],
        ))
        .expect("sent");
        let mut looks = 0;
        let waited = atomos_init::arrival::awaited(&mut kernel, deadline, || {
            looks += 1;
            Ok::<_, Error>(std::ops::ControlFlow::<(), u32>::Continue(looks))
        });
        assert!(matches!(
            waited,
            Ok(atomos_init::arrival::Waited::Expired(1))
        ));
        // Until the deadline, and no longer: a wait that is given any fixed
        // time of a second or more -- PID 1's whole patience among them --
        // in place of what is left of the deadline ends past the bound.
        let waited_for = start.elapsed();
        assert!(waited_for >= Duration::from_millis(200), "{waited_for:?}");
        assert!(
            waited_for < Duration::from_millis(200) + Duration::from_secs(1),
            "{waited_for:?}"
        );
        // And a deadline passed is not waited for at all.
        assert!(matches!(kernel.heard(start), Ok(None)));
    }

    #[test]
    fn the_kernel_s_announcements_are_listened_to_without_privilege_until_a_deadline() {
        use atomos_init::arrival::Announcements as _;

        // What the kernel announces here meanwhile -- another test's
        // device, or nothing -- is heard or waited out, and never past the
        // deadline.
        let mut kernel = Kernel::listening().expect("the kernel's group, unprivileged");
        let deadline = std::time::Instant::now();
        assert!(matches!(kernel.heard(deadline), Ok(None)));
    }

    #[test]
    fn what_is_lost_or_unread_calls_for_a_look_and_an_end_is_said() {
        use std::time::Instant;

        use atomos_init::arrival::Announcements as _;
        use atomos_testkit::timeout::Timeout;

        let (sent, mut kernel) = played();
        let deadline = Instant::now() + Timeout::Answer.duration();
        // Longer than any announcement: what it said is not known.
        sent.send(&vec![
            b'x';
            atomos_syscall::net::netlink::uevent::LONGEST + 1
        ])
        .expect("sent");
        assert!(matches!(kernel.heard(deadline), Ok(Some(_))));
        sent.send(b"libudev\0").expect("sent");
        assert!(matches!(kernel.heard(deadline), Ok(Some(_))));
        // A stream's end is no device's: said, and the wait ends. The
        // socket is shut for writing, which a copy of its descriptor in a
        // child another test spawns meanwhile does not keep open, as it
        // would a close.
        let (written, read) = std::os::unix::net::UnixStream::pair().expect("a pair");
        read.set_nonblocking(true).expect("not waiting");
        written.shutdown(std::net::Shutdown::Write).expect("shut");
        let ended = Kernel::over(read.into()).heard(deadline);
        assert_eq!(
            ended.map_err(|error| error.to_string()),
            Err(
                "hearing the kernel's announcements of its devices: unexpected end of file"
                    .to_owned()
            )
        );
        // What is no socket is said by the kernel's answer: a pipe with a
        // byte in it, readable whoever else holds its other end.
        let (pipe, mut writer) = std::io::pipe().expect("a pipe");
        std::io::Write::write_all(&mut writer, b"x").expect("written");
        let failed = Kernel::over(pipe.into()).heard(deadline);
        assert!(matches!(failed, Err(Error::Unheard { .. })), "{failed:?}");
    }

    /// Verifies: REQ-BOOT-251. Technique: partition (the record handed on,
    /// and not). Oracle: specification -- each finding said on a line of
    /// its own, the count of the sets, and why nothing was handed, each
    /// line of words apart by one space.
    #[test]
    fn what_pid_1_says_of_the_machine_record_is_one_line_each() {
        let handed = esp::record::Handed {
            sets: 2,
            left: 0,
            findings: vec!["/dev/vda1 A: generation 3".to_owned()],
        };
        let said = record_said(&Ok(Some(handed)));
        assert_eq!(record_said(&Ok(None)), []);
        assert_eq!(
            said,
            [
                (
                    Priority::Info,
                    "atomos-init: the machine record: /dev/vda1 A: generation 3".to_owned()
                ),
                (
                    Priority::Info,
                    "atomos-init: the sets of the vault's files the machine record hands on to \
                     the unit that opens it: 2"
                        .to_owned()
                ),
            ]
        );
        let unhanded = record_said(&Err(std::io::ErrorKind::ReadOnlyFilesystem.into()));
        assert_eq!(
            unhanded,
            [(
                Priority::Warning,
                "atomos-init: the machine record is not handed on, so the vault opens from the \
                 seal its ESP's tree keeps, where it keeps one: read-only filesystem or storage \
                 medium"
                    .to_owned()
            )]
        );
        for (_, line) in said.iter().chain(&unhanded) {
            assert!(!line.contains("  ") && !line.contains('\n'), "{line:?}");
        }
    }

    /// The messages the tests of `esp::record` hash, each beside the
    /// SHA-256 `sha256sum` took of it.
    mod known {
        include!("esp/known_digests.rs");
    }

    /// Verifies: REQ-BOOT-249. Technique: reference (every message the
    /// record's reader is tested with). Oracle: reference (GNU coreutils'
    /// `sha256sum`, whose digests the table holds beside each message).
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "PID 1 links the C library alone: the kernel's SHA-256 (decision 0039, CONTRIBUTING.md §13)"
    )]
    fn the_kernel_s_sha256_is_each_digest_sha256sum_took() {
        for (message, digest) in known::KNOWN {
            let hashed =
                atomos_syscall::net::alg::sha256(&known::bytes_of(message)).expect("hashed");
            assert_eq!(hashed.to_vec(), known::bytes_of(digest), "{message}");
        }
    }

    /// Verifies: REQ-BOOT-74, REQ-BOOT-249. Technique: scenario (the ID
    /// read, the record read beside it with no SHA-256 taken of its copy,
    /// the ID read again). Oracle: specification (Q-130: the machine's ID is
    /// its ESP's file, read where it is and made only where none is;
    /// decision 0304 §3: what PID 1 reads of the record before the vault is
    /// the vault's files alone).
    #[test]
    fn the_machine_id_is_the_fat_file_s_whatever_a_copy_of_the_record_beside_it_holds() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-init-record-beside-")
            .tempdir()
            .expect("a directory of the test's own");
        // The ESP as atomos lays it, its ID in its FAT tree, and copy A of a
        // record in the room it keeps, holding another machine's ID.
        let path = temporary.path().join("esp.img");
        std::fs::File::create(&path)
            .and_then(|file| file.set_len(BYTES))
            .expect("sized");
        let file = an_esp(&path);
        let old = b"0123456789abcdef0123456789abcdef\n";
        let guid = [0x5A; 16];
        let mut record = atomos_machine_record::record::Record::new();
        record
            .put(atomos_machine_record::entry::Entry::File(
                atomos_machine_record::entry::File::MachineId,
                b"fedcba9876543210fedcba9876543210\n".to_vec(),
            ))
            .expect("bounded");
        let header = atomos_machine_record::copy::Header {
            partition: guid,
            generation: 1,
            anchored: None,
        };
        let copy = atomos_machine_record::copy::Message::of(&header, &record)
            .expect("fits")
            .sealed([0; 32], [0; 32]);
        let room = atomos_machine_record::region::Region::Reserved
            .within(BYTES)
            .expect("the room");
        file.write_all_at(&copy, room.start).expect("laid");
        // The tree PID 1 mounts it as: its ID file.
        let mounted = temporary.path().join("efi");
        std::fs::create_dir_all(mounted.join(esp::DIRECTORY)).expect("made");
        std::fs::write(mounted.join(esp::ID_FILE), old).expect("written");

        // PID 1's order: the ID first, from the FAT file.
        let first = read_or_make(&mounted).expect("read");
        assert_eq!(
            first,
            ("0123456789abcdef0123456789abcdef".to_owned(), false)
        );
        // Then the record: its copy read, the kernel taking no SHA-256.
        let copies = esp::record::copies(&file, guid, BYTES, |_| Err::<[u8; 32], _>("no AF_ALG"));
        assert!(
            matches!(&copies[0].1, Err(esp::record::Missing::Unhashed(why)) if why == "no AF_ALG"),
            "{:?}",
            copies[0].1
        );
        let run = temporary.path().join("run");
        let read = esp::record::Read {
            booted: vec![("/dev/vda1".to_owned(), copies)],
            ..esp::record::Read::default()
        };
        let handed = esp::record::hand(&run, &read)
            .expect("handed")
            .expect("a trace of a record is said");
        assert_eq!(handed.sets, 0);
        // The ID stays the file's, read and not made, and no file of it,
        // on the tree or on the volume, was written anew.
        assert_eq!(read_or_make(&mounted).expect("read"), first);
        assert_eq!(
            std::fs::read(mounted.join(esp::ID_FILE)).expect("there"),
            old
        );
        let volume = atomos_fat::edit::Editor::open(&file, 0, BYTES).expect("FAT32");
        assert_eq!(
            volume.file(esp::ID_FILE, WHOLE).expect("read"),
            Some(old.to_vec()),
            "the copy in the room is outside the tree"
        );
    }

    /// A machine's root of a test's own, as PID 1 reads its disks: the
    /// kernel's disks `vda` -- a GPT of four entries of 128 bytes on blocks
    /// of 512, the second partition's unique GUID `wanted` -- and `loop0`,
    /// `ram0`, `zram0` and `dm-0`; the partitions `vda1` and `vda2` as the
    /// kernel numbers them; and a device on two buses of five, each with its
    /// modalias.
    fn a_machine(wanted: [u8; 16]) -> tempfile::TempDir {
        let machine = tempfile::Builder::new()
            .prefix("atomos-init-machine-")
            .tempdir()
            .expect("a directory of the test's own");
        let put = |path: &str, bytes: &[u8]| {
            let path = machine.path().join(path);
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
            std::fs::write(path, bytes).expect("written");
        };
        for disk in ["loop0", "ram0", "zram0", "dm-0"] {
            put(
                &format!("sys/block/{disk}/queue/logical_block_size"),
                b"512\n",
            );
        }
        put("sys/block/vda/queue/logical_block_size", b"512\n");
        put("sys/block/vda/vda1/partition", b"1\n");
        put("sys/block/vda/vda2/partition", b"2\n");
        let mut disk = vec![0u8; 512 * 3];
        disk[512..520].copy_from_slice(b"EFI PART");
        disk[512 + 72..512 + 80].copy_from_slice(&2_u64.to_le_bytes());
        disk[512 + 80..512 + 84].copy_from_slice(&4_u32.to_le_bytes());
        disk[512 + 84..512 + 88].copy_from_slice(&128_u32.to_le_bytes());
        disk[1024 + 128 + 16..1024 + 128 + 32].copy_from_slice(&wanted);
        put("dev/vda", &disk);
        put(
            "sys/bus/pci/devices/0000:00:04.0/modalias",
            b"pci:v00001AF4d00001001\n",
        );
        put(
            "sys/bus/virtio/devices/virtio1/modalias",
            b"virtio:d00000002v00001AF4\n",
        );
        put("sys/bus/virtio/devices/virtio2/vendor", b"0x1af4\n");
        machine
    }

    /// Verifies: REQ-BOOT-51. Technique: equivalence partitioning of the
    /// kernel's block devices -- a disk, and each kind that is none: loop,
    /// RAM, compressed RAM, the device-mapper's -- and of a disk's
    /// partitions by number: the first, the second, one past the last.
    /// Oracle: sysfs(5) and the kernel's block layer, written out by hand
    /// in the test's machine: a disk is a directory of `/sys/block`, a
    /// partition a directory of its disk's holding its number in
    /// `partition`, and its node the same name under `/dev`.
    #[test]
    fn the_disks_are_the_kernel_s_and_a_partition_is_found_by_its_number() {
        let machine = a_machine([7; 16]);
        assert_eq!(disks(machine.path()), ["vda"]);
        assert_eq!(
            node(machine.path(), "vda", 2),
            Some(machine.path().join("dev/vda2"))
        );
        assert_eq!(
            node(machine.path(), "vda", 1),
            Some(machine.path().join("dev/vda1"))
        );
        assert_eq!(node(machine.path(), "vda", 3), None);
        assert_eq!(node(machine.path(), "vdb", 1), None);
        let none = tempfile::Builder::new()
            .prefix("atomos-init-no-machine-")
            .tempdir()
            .expect("a directory of the test's own");
        assert_eq!(disks(none.path()), Vec::<String>::new());
        assert_eq!(modaliases(none.path()), Vec::<String>::new());
    }

    /// Verifies: REQ-BOOT-51. Technique: example-based over a GPT written
    /// byte by byte, and partitioning of the GUID looked for: on the disk,
    /// on none; and of the disk's block size: a number, a word that is none.
    /// Oracle: UEFI 2.10 section 5.3 (the GPT header at the second block,
    /// its entries where it says, the unique GUID at bytes 16 to 32 of an
    /// entry), the partition's number counted from one, the kernel's
    /// Documentation/ABI/stable/sysfs-block (`queue/logical_block_size`,
    /// the logical block's size in bytes, a decimal number), and
    /// `entries_on`'s documented rule: a block it misreads finds no
    /// table.
    #[test]
    fn the_partition_a_guid_names_is_read_off_the_disk_s_own_table() {
        let wanted = [7; 16];
        let machine = a_machine(wanted);
        let (entries, size) = entries_on(machine.path(), "vda").expect("a table");
        assert_eq!(size, 128);
        assert_eq!(entries.len(), 512);
        assert_eq!(&entries[128 + 16..128 + 32], &wanted[..]);
        assert!(entries[..128].iter().all(|byte| *byte == 0));
        assert_eq!(entries_on(machine.path(), "loop0"), None);
        let carrying = |guid| {
            esp::partition_number(&entries, size, guid)
                .and_then(|number| node(machine.path(), "vda", number))
        };
        assert_eq!(carrying(wanted), Some(machine.path().join("dev/vda2")));
        assert_eq!(carrying([8; 16]), None);
        std::fs::write(
            machine
                .path()
                .join("sys/block/vda/queue/logical_block_size"),
            "none\n",
        )
        .expect("written");
        assert_eq!(entries_on(machine.path(), "vda"), None);
    }

    /// Verifies: REQ-BOOT-51. Technique: equivalence partitioning of the
    /// buses -- one with a device that says its modalias, one with a device
    /// that says it and one that does not, and three absent. Oracle:
    /// sysfs(5): each device's `modalias` file, its line without the end.
    #[test]
    fn the_modaliases_are_each_device_s_on_the_buses_a_disk_sits_behind() {
        let machine = a_machine([7; 16]);
        assert_eq!(
            modaliases(machine.path()),
            ["pci:v00001AF4d00001001", "virtio:d00000002v00001AF4"]
        );
    }
}
