// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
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
//! archive it has taken what it was handed as the desktop's helpers take
//! it (`atomos_confinement::helper`, decision 0350) -- the archive at 0,
//! its channel at 1 -- read the archive's [`length`] and confined itself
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

use atomos_confinement::channel::Serving;
use atomos_confinement::helper;
use atomos_confinement::layers::{self, Confinement, Limits};
use atomos_confinement::system_calls::AllowList;

pub use channel::PROGRESS_EVERY;
pub use serve::serve;

/// The reader, as what it says of its work names it.
const NAME: &str = "the archive reader";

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

/// The length of `archive`, the file the reader was handed, read before
/// it is confined: a file's status is a call off its list.
///
/// # Errors
///
/// What the kernel answered.
pub fn length(archive: &File) -> Result<u64, io::Error> {
    archive.metadata().map(|metadata| metadata.len())
}

/// The reader confined by its limits and its list, for good: first thing
/// after it took what it was handed, while it has one thread. A layer that
/// cannot be laid ends it (`layers::confine`).
pub fn confine() {
    layers::confine(&Confinement {
        limits: LIMITS,
        system_calls: &system_calls(),
        beneath: &[],
    });
}

/// The reader's work on what it was handed, the archive `length` bytes
/// long: [`serve`]d; why it ended returned, or why its length could not be
/// read. Nothing it was handed is dropped: closing a descriptor is a call
/// off the reader's list.
#[must_use]
pub fn work(archive: &File, channel: &dyn Serving, length: Result<u64, io::Error>) -> io::Error {
    match length {
        Ok(length) => serve(archive, length, channel),
        Err(error) => error,
    }
}

/// The reader's life after its `--version`, as every helper's
/// (`atomos_confinement::helper::main`): what it was handed taken, the
/// archive's length read, confined, its work done and why it ended said.
pub fn main() -> ! {
    helper::main(
        NAME,
        &[],
        |given| {
            let length = given.map_or_else(
                || Err(io::ErrorKind::NotFound.into()),
                |given| length(&given.input),
            );
            confine();
            length
        },
        |given, length| work(&given.input, &given.channel, length),
    )
}
