// SPDX-License-Identifier: GPL-3.0-or-later

//! One look at the machine -- its clock, processors, memory, interfaces,
//! disks and processes, read together -- and the [`Source`] a look is
//! taken from: the kernel through [`crate::reader::Reader`], or what a test
//! hands the program.

use std::sync::Arc;

use crate::accounts::Accounts;
use crate::file_systems::FileSystem;
use crate::proc::cpu::Cpus;
use crate::proc::diskstats::Disk;
use crate::proc::io::Io;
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

/// One process, as a sample read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessSample {
    /// Its `stat` line.
    pub stat: Stat,
    /// Its real user ID.
    pub uid: u32,
    /// Its resident memory, in bytes.
    pub resident: u64,
    /// Of that, what is shared, in bytes.
    pub shared: u64,
    /// What it read and wrote, where its user may know.
    pub io: Option<Io>,
    /// Its command line.
    pub arguments: Vec<String>,
}

/// Where the program takes its looks from, and sends its signals through.
///
/// A look takes the source whole (`&mut self`); a signal only reads it
/// (`&self`), so a program may hold the source under a read-write lock and
/// send a signal while a look is not being taken. The file systems are
/// read through a handle of their own ([`Source::mounts`]), held outside
/// that lock: a file system that no longer answers -- a hard-mounted NFS
/// share whose server is gone -- holds up only the file systems' reading,
/// never a look or a signal.
pub trait Source: Send + Sync {
    /// A look at the machine now, with its processes and the accounts
    /// read anew where `processes` asks for them: a look for the graphs
    /// alone reads neither, the costly part of a look on a machine of many
    /// processes.
    ///
    /// # Errors
    ///
    /// [`reader::Error`] where a file the look needs could not be read.
    fn sample(&mut self, processes: bool) -> Result<Sample, reader::Error>;

    /// The reader of the file systems mounted, which the program asks on a
    /// thread of its own.
    fn mounts(&self) -> Arc<dyn FileSystems>;

    /// `action` sent to `target`.
    ///
    /// # Errors
    ///
    /// [`signal::Error`] where it was not sent.
    fn send(&self, target: &Target, action: Action) -> Result<(), signal::Error>;

    /// The user ID of the person the program runs for.
    fn own_uid(&self) -> u32;

    /// The accounts' names, as last read.
    fn accounts(&self) -> &Accounts;
}

/// Where the file systems mounted are read from: the kernel's mount table
/// through [`crate::reader::Mounted`], or what a test hands the program.
pub trait FileSystems: Send + Sync {
    /// The file systems mounted now.
    ///
    /// # Errors
    ///
    /// [`reader::Error`] where the mount table could not be read.
    fn file_systems(&self) -> Result<Vec<FileSystem>, reader::Error>;
}
