// SPDX-License-Identifier: GPL-3.0-or-later

//! One look at the machine -- its clock, processors, memory, interfaces,
//! disks and processes, read together -- and the [`Source`] a look is
//! taken from: the kernel through [`crate::reader::Reader`], or what a test
//! hands the program.

use std::collections::BTreeSet;
use std::sync::Arc;

use crate::accounts::Accounts;
use crate::file_systems::FileSystem;
use crate::open_files::OpenFile;
use crate::proc::cpu::Cpus;
use crate::proc::diskstats::Disk;
use crate::proc::io::Io;
use crate::proc::maps::Map;
use crate::proc::meminfo::Memory;
use crate::proc::net_dev::Interface;
use crate::proc::stat::Stat;
use crate::proc::uptime::Uptime;
use crate::reader;
use crate::signal::{self, Action, Target};

/// One look at the machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sample {
    /// When it was taken.
    pub uptime: Uptime,
    /// The processors' times.
    pub cpus: Cpus,
    /// Memory and swap.
    pub memory: Memory,
    /// The physical network interfaces, in the order of their names.
    pub interfaces: Vec<Interface>,
    /// The whole disks, in the order of their names.
    pub disks: Vec<Disk>,
    /// The processes, in the order of their IDs; none where the look did
    /// not ask for them.
    pub processes: Vec<ProcessSample>,
    /// The processes beyond [`reader::PROCESSES`], left out, which the
    /// program says; nought where the look did not ask for the processes.
    pub omitted: usize,
}

impl Sample {
    /// The user IDs its processes run as, each once.
    #[must_use]
    pub fn uids(&self) -> BTreeSet<u32> {
        self.processes.iter().map(|process| process.uid).collect()
    }
}

/// One process, as a sample read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessSample {
    /// Its `stat` line.
    pub stat: Stat,
    /// Its real user ID.
    pub uid: u32,
    /// Its address space, its virtual memory, in bytes.
    pub virtual_size: u64,
    /// Its resident memory, in bytes.
    pub resident: u64,
    /// Of that, what is shared, in bytes.
    pub shared: u64,
    /// What it read and wrote, where its user may know.
    pub io: Option<Io>,
    /// Its command line.
    pub arguments: Vec<String>,
    /// What [`Wanted::extras`] asked for beyond these, each where the
    /// kernel showed it.
    pub extras: Found,
}

/// A file of a process's beyond those every table reads, which a column or
/// a process's properties ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Extra {
    /// Its writable memory: the private pages it changed (`smaps_rollup`).
    Writable,
    /// Its security module's label (`attr/current`).
    SecurityContext,
    /// The kernel function it waits in (`wchan`).
    WaitingChannel,
    /// Its control groups (`cgroup`).
    ControlGroup,
}

impl Extra {
    /// Every one, in the order above.
    #[cfg(test)]
    pub(crate) const ALL: [Self; 4] = [
        Self::Writable,
        Self::SecurityContext,
        Self::WaitingChannel,
        Self::ControlGroup,
    ];

    /// Its bit in [`Extras`].
    const fn bit(self) -> u8 {
        match self {
            Self::Writable => 1,
            Self::SecurityContext => 2,
            Self::WaitingChannel => 4,
            Self::ControlGroup => 8,
        }
    }
}

/// A set of [`Extra`]s.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Extras(u8);

impl Extras {
    /// Every one.
    pub const ALL: Self = Self(15);

    /// Whether `extra` is in it.
    #[must_use]
    pub const fn contains(self, extra: Extra) -> bool {
        self.0 & extra.bit() != 0
    }

    /// It with `extra`.
    #[must_use]
    pub(crate) const fn with(self, extra: Extra) -> Self {
        Self(self.0 | extra.bit())
    }
}

impl FromIterator<Extra> for Extras {
    fn from_iter<I: IntoIterator<Item = Extra>>(extras: I) -> Self {
        extras.into_iter().fold(Self::default(), Self::with)
    }
}

/// What a process's extra files said, each where it was asked for and the
/// kernel showed it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Found {
    /// Its writable memory, in bytes.
    pub writable: Option<u64>,
    /// Its security module's label (the `unconfined` of `AppArmor`, a profile and
    /// its mode).
    pub security_context: Option<String>,
    /// The kernel function it waits in.
    pub waiting_channel: Option<String>,
    /// Its control groups, as upstream names them
    /// ([`crate::proc::cgroup::name`]).
    pub control_group: Option<String>,
}

/// What a look at the machine asks for beyond its times, memory, interfaces
/// and disks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Wanted {
    /// The processes, and the accounts read anew with them.
    pub processes: bool,
    /// The files of each process beyond those every table reads.
    pub extras: Extras,
}

/// A process's properties beyond its row: what its properties show.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Details {
    /// Its extra files, every one asked for.
    pub found: Found,
}

/// Where the program takes its looks from, and sends its signals through.
///
/// A look takes the source whole (`&mut self`); a signal only reads it
/// (`&self`), so a program may hold the source under a read-write lock and
/// send a signal while a look is not being taken. The file systems are
/// read through a handle of their own ([`Source::mounts`]), held outside
/// that lock: a file system that no longer answers -- a hard-mounted NFS
/// share whose server is gone -- holds up only the file systems' reading,
/// never a look or a signal. So are one process's own files
/// ([`Source::process_files`]): a browser's memory maps, which the kernel
/// writes by walking every page of the process, hold up only the dialog
/// that shows them, never the graphs or the table. And so are the
/// accounts' names ([`Source::names`]): a user database that does not
/// answer holds up only the table that asks it, never a signal.
pub trait Source: Send + Sync {
    /// A look at the machine now, with its processes where `wanted` asks
    /// for them, each process's extra files
    /// too where it asks for those: a look for the graphs alone reads
    /// neither, the costly part of a look on a machine of many processes.
    ///
    /// # Errors
    ///
    /// [`reader::Error`] where a file the look needs could not be read.
    fn sample(&mut self, wanted: &Wanted) -> Result<Sample, reader::Error>;

    /// The reader of the file systems mounted, which the program asks on a
    /// thread of its own.
    fn mounts(&self) -> Arc<dyn FileSystems>;

    /// The reader of one process's own files -- its properties, memory
    /// maps and open files -- which the program asks outside the source's
    /// lock.
    fn process_files(&self) -> Arc<dyn ProcessFiles>;

    /// `action` sent to `target`.
    ///
    /// # Errors
    ///
    /// [`signal::Error`] where it was not sent.
    fn send(&self, target: &Target, action: Action) -> Result<(), signal::Error>;

    /// The user ID of the person the program runs for.
    fn own_uid(&self) -> u32;

    /// Where the accounts' names are asked, which the program asks
    /// outside the source's lock.
    fn names(&self) -> Arc<dyn Names>;
}

/// Where the accounts' names are asked: systemd's user database through
/// [`crate::accounts::UserDatabase`], or what a test hands the program.
pub trait Names: Send + Sync {
    /// The names of the accounts `uids` run as -- the processes' of one
    /// sample ([`Sample::uids`]) -- and what the program says of the
    /// asking ([`Accounts::fault_begun`], [`Accounts::refusal_begun`]).
    fn named(&self, uids: &BTreeSet<u32>) -> Arc<Accounts>;
}

/// Where one process's own files are read from, for the process a person
/// chose: the kernel's `/proc` through [`crate::reader::ProcessDirectories`],
/// or what a test hands the program.
pub trait ProcessFiles: Send + Sync {
    /// The properties of `target` beyond its row: every extra file, each
    /// none where it cannot be read.
    ///
    /// # Errors
    ///
    /// [`reader::Error::Gone`] where it has ended or its ID names another,
    /// and [`reader::Error`]'s others where its directory could not be
    /// read.
    fn details(&self, target: &Target) -> Result<Details, reader::Error>;

    /// The memory maps of `target`, in the order of their addresses.
    ///
    /// # Errors
    ///
    /// [`reader::Error::Gone`] where it has ended or its ID names another,
    /// [`reader::Error::Refused`] where the kernel does not show them --
    /// another user's process -- and the others where they could not be
    /// read.
    fn memory_maps(&self, target: &Target) -> Result<Vec<Map>, reader::Error>;

    /// The open files of `target`, in the order of their descriptors.
    ///
    /// # Errors
    ///
    /// As [`ProcessFiles::memory_maps`].
    fn open_files(&self, target: &Target) -> Result<Vec<OpenFile>, reader::Error>;
}

/// Where the file systems mounted are read from: the kernel's mount table
/// through [`crate::reader::Mounted`], or what a test hands the program.
pub trait FileSystems: Send + Sync {
    /// The file systems mounted now: those that hold a person's data, or
    /// every one where `all` asks (upstream's `show-all-fs`).
    ///
    /// # Errors
    ///
    /// [`reader::Error`] where the mount table could not be read.
    fn file_systems(&self, all: bool) -> Result<Vec<FileSystem>, reader::Error>;
}

#[cfg(test)]
mod tests {
    use super::{Extra, Extras};

    #[test]
    fn a_set_of_extras_holds_what_it_was_made_of() {
        let none = Extras::default();
        assert!(Extra::ALL.iter().all(|extra| !none.contains(*extra)));
        let two: Extras = [Extra::Writable, Extra::ControlGroup].into_iter().collect();
        assert!(two.contains(Extra::Writable));
        assert!(two.contains(Extra::ControlGroup));
        assert!(!two.contains(Extra::SecurityContext));
        assert!(!two.contains(Extra::WaitingChannel));
        assert_eq!(Extra::ALL.into_iter().collect::<Extras>(), Extras::ALL);
        assert_eq!(two.with(Extra::Writable), two);
    }
}
