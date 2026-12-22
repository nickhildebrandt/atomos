// SPDX-License-Identifier: GPL-3.0-or-later

//! A frame handed to the program: its pixels written into a memory file
//! (`memfd_create(2)`) that is then sealed against writing, growing and
//! shrinking, and sent beside the frame's header (decision 0247).
//!
//! The seals are the helper's own and the program checks them: once the
//! write seal is on, no process -- the helper, if a picture took it over,
//! included -- can change a byte, and no mapping that could was left open,
//! for the kernel refuses the seal while one is. So the program checks the
//! frame's size once and maps it as it is, without a copy, for as long as
//! it shows it. glycin's loaders hand their frames over the same way.
//!
//! The pixels are written by `write(2)`, not through a mapping: `mmap` is
//! on the helper's list for its allocator already, but `atomos-syscall`
//! wraps no `mmap(2)`, and this crate maps nothing without one, having no
//! `unsafe` of its own (§3). The write costs one copy of a screen's frame.

use std::fs::File;
use std::io::{self, Write as _};
use std::os::fd::AsFd as _;
use std::os::unix::net::UnixDatagram;

use atomos_picture::protocol::Message;
use atomos_syscall::fs::{MemfdFlags, SealFlags, fcntl_add_seals, memfd_create};
use atomos_syscall::net::{SendFlags, sendmsg};

use crate::Answer;

/// The name a frame's memory file is given, which `/proc` shows.
const NAME: &str = "atomos-picture-frame";

/// The seals a frame's memory is given: every one, the seal against more
/// seals last.
const SEALS: SealFlags = SealFlags::WRITE
    .union(SealFlags::GROW)
    .union(SealFlags::SHRINK)
    .union(SealFlags::SEAL);

/// `answer` sent on `channel`: its metadata, then its frame's header with
/// the sealed memory beside it.
///
/// # Errors
///
/// What the kernel answered where the memory could not be made, written or
/// sealed, or a message not sent; a record the writer refuses, which a
/// record the reader read never is.
pub fn sent(channel: &UnixDatagram, answer: &Answer) -> Result<(), io::Error> {
    let block = answer.metadata().map_err(io::Error::other)?;
    let memory = sealed(&answer.pixels)?;
    channel.send(&Message::Metadata(block).bytes())?;
    sendmsg(
        channel,
        &Message::Frame(answer.header).bytes(),
        &[memory.as_fd()],
        SendFlags::NOSIGNAL,
    )?;
    Ok(())
}

/// A memory file holding `pixels`, sealed.
///
/// # Errors
///
/// What the kernel answered.
pub fn sealed(pixels: &[u8]) -> Result<File, io::Error> {
    let mut memory = File::from(memfd_create(
        NAME,
        MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
    )?);
    memory.write_all(pixels)?;
    fcntl_add_seals(&memory, SEALS)?;
    Ok(memory)
}
