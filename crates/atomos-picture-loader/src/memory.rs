// SPDX-License-Identifier: GPL-3.0-or-later

//! A frame handed to the program: its metadata sent, then its header with
//! its pixels beside it in a memory file sealed against every change, by
//! the one sealed transport of the helpers (`atomos_confinement::frame`,
//! decision 0247 §3), whose seals the program checks before it maps a
//! byte.

use std::io;
use std::os::fd::AsFd as _;
use std::os::unix::net::UnixDatagram;

use atomos_confinement::frame;
use atomos_picture::protocol::Message;
use atomos_syscall::net::{SendFlags, sendmsg};

use crate::Answer;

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
    let memory = frame::sealed(&answer.pixels)?;
    channel.send(&Message::Metadata(block).bytes())?;
    sendmsg(
        channel,
        &Message::Frame(answer.header).bytes(),
        &[memory.as_fd()],
        SendFlags::NOSIGNAL,
    )?;
    Ok(())
}
