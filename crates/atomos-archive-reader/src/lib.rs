// SPDX-License-Identifier: GPL-3.0-or-later

//! The archive reader's confinement and its work, a library so that the
//! probe of its tests (`tests/confined.rs`) lays the same layers with the
//! same limits and list and does the same work (§5d rule 4). The program
//! is `src/main.rs`.
//!
//! The reader (decision 0114 as amended 2026-12-20, decision 0139) is
//! handed an archive the Archive Manager must not trust, tells its format,
//! lists it and decodes the entries asked for -- tar and ZIP by atomos's
//! own readers (`atomos-archive-read`, decision 0135), every compression by
//! Debian's libraries (decision 0039) -- and answers in the protocol of
//! `atomos_archive_manager_model::protocol`. Before it reads a byte of the
//! archive it has taken its descriptors ([`given`]) and confined itself
//! ([`confine`]) by its [`LIMITS`] and its list of system calls,
//! `data/system-calls`, the trace of its reference work. One reader reads
//! one archive, for as long as the archive is open. Its command line's
//! tree, by which `main` reads its words before it takes a descriptor, is
//! [`command_line`].

#![forbid(unsafe_code)]

mod channel;
pub mod command_line;
pub mod decoding;
mod identify;
mod serve;
mod single;
mod tar;
mod zip;

use std::fs::File;
use std::io;
use std::os::fd::{AsFd as _, OwnedFd};

use atomos_confinement::layers::{self, Confinement, Limits};
use atomos_confinement::system_calls::AllowList;

pub use channel::PROGRESS_EVERY;
pub use serve::serve;

/// The reader's limits: its decoders' budget of a gibibyte
/// ([`decoding::DECODER_MEMORY`]) and a quarter more for the program, its
/// buffers and a ZIP archive's central directory; no file grown; eight
/// descriptors; and a day of processor time -- a backstop only: what ends
/// a reader stuck on hostile input is the engine's deadline of no progress
/// (`reading::QUIET`), and a day is more than any archive a machine holds
/// takes to decode.
pub const LIMITS: Limits = Limits {
    address_space: (1 << 30) + (256 << 20),
    file_size: 0,
    descriptors: 8,
    processor_seconds: 24 * 60 * 60,
};

/// The reader's list of system calls, compiled in: the trace of its
/// reference work (`tests/confined.rs` makes it again with
/// `ATOMOS_BLESS=1`).
pub const SYSTEM_CALLS: &str = include_str!("../data/system-calls");

/// The reader's list: [`SYSTEM_CALLS`] read. A list not made holds why,
/// and the reader's start ends with it (`AllowList::made`).
#[must_use]
pub fn system_calls() -> AllowList {
    AllowList::made(SYSTEM_CALLS, [])
}

/// What the reader is handed: the archive, descriptor 0, its length, and
/// the channel, descriptor 1.
#[derive(Debug)]
pub struct Given {
    /// The archive, read-only.
    pub archive: File,
    /// Its length, read before the reader is confined.
    pub length: u64,
    /// The channel to the engine, a `SOCK_SEQPACKET` socket.
    pub channel: OwnedFd,
}

/// The reader's descriptors taken, and the archive's length read, while a
/// descriptor may still be copied and a file's status read.
///
/// # Errors
///
/// What the kernel answered where one could not be copied or read.
#[expect(
    clippy::disallowed_methods,
    reason = "the reader's channel is its standard output, the descriptor the engine hands it: a channel handed to a child (CONTRIBUTING.md §6b)"
)]
pub fn given() -> Result<Given, io::Error> {
    let archive = File::from(io::stdin().as_fd().try_clone_to_owned()?);
    let length = archive.metadata()?.len();
    let channel = io::stdout().as_fd().try_clone_to_owned()?;
    Ok(Given {
        archive,
        length,
        channel,
    })
}

/// The reader confined by its limits and its list, for good: first thing
/// after [`given`], while it has one thread. A layer that cannot be laid
/// ends it (`layers::confine`).
pub fn confine() {
    layers::confine(&Confinement {
        limits: LIMITS,
        system_calls: &system_calls(),
        beneath: &[],
    });
}

/// The reader's work on what it was handed: [`serve`]d, or nothing where
/// its descriptors could not be taken -- there is nothing to answer on.
/// `given` is borrowed and never dropped: closing a descriptor is a call
/// off the reader's list.
pub fn work(given: &Result<Given, io::Error>) {
    match given {
        Ok(Given {
            archive,
            length,
            channel,
        }) => {
            let failed = serve(archive, *length, channel);
            layers::ended("the archive reader's work ended", &failed);
        }
        Err(error) => layers::ended("the archive reader's descriptors could not be taken", error),
    }
}
