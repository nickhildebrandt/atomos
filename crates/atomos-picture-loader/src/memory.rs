// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `glycin`: `glycin-utils/src/memory/shared.rs`; the frame written into a memory file,
//! read and rewritten, no line translated, the file made and sealed by the program and only written
//! into here.
//!
//! A frame handed to the program: its pixels written into the memory file
//! its request brought (`memfd_create(2)`, the program's), then the
//! picture's orientation and the frame's header sent (decision 0247).
//!
//! The program made the memory, empty and open to sealing, and seals it
//! against writing, growing, shrinking and further seals once the header
//! has come: the seals are the program's, set where the helper cannot
//! leave them off, and the kernel refuses the write seal while a mapping
//! that could write is left. So the program checks the frame's length once
//! and maps it as it is, without a copy, for as long as it shows it.
//!
//! The helper makes no memory file and sends no descriptor. A descriptor's
//! send is refused (`ETOOMANYREFS`) while the sender's user has more
//! descriptors in flight than the sender may open, and the helper may open
//! eight: its frames would depend on what the person's other processes
//! pass at the moment. Making no memory file, it holds none but those its
//! requests brought -- at most five beside its three descriptors, each
//! bounded by its limit of a file's size.
//!
//! The pixels are written by `pwrite(2)` at the memory's start, not
//! through a mapping: atomos lends a mapped file's bytes only for reading
//! (`atomos_syscall_process::mapping::ReadOnly`), never for writing, and
//! this crate maps nothing without it, having no `unsafe` of its own (§3).
//! The write costs one copy of a screen's frame.

use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt as _;

use atomos_confinement::channel::Serving;
use atomos_picture::protocol::{Message, Refusal};

use crate::Answer;

/// `answer` handed over on `channel`: its pixels written into `memory`,
/// then its metadata and its frame's header sent; [`Refusal::Memory`]
/// sent instead where the pixels could not be written.
///
/// # Errors
///
/// What the kernel answered where a message was not sent.
pub fn handed(channel: &dyn Serving, answer: &Answer, memory: &File) -> Result<(), io::Error> {
    if written(memory, &answer.pixels).is_err() {
        return refused(channel, Refusal::Memory);
    }
    channel.answer(&Message::Metadata(answer.metadata()).bytes(), &[])?;
    channel.answer(&Message::Frame(answer.header).bytes(), &[])?;
    Ok(())
}

/// `refusal` sent on `channel`.
///
/// # Errors
///
/// What the kernel answered where it was not sent.
pub fn refused(channel: &dyn Serving, refusal: Refusal) -> Result<(), io::Error> {
    channel
        .answer(&Message::Refused(refusal).bytes(), &[])
        .map_err(io::Error::from)
}

/// `pixels` written into `memory` from its start.
///
/// # Errors
///
/// What the kernel answered: the memory sealed against growing or
/// writing. A frame past the helper's limit of a file's size is no error:
/// the kernel ends the helper (`SIGXFSZ`).
pub fn written(memory: &File, pixels: &[u8]) -> Result<(), io::Error> {
    memory.write_all_at(pixels, 0)
}
