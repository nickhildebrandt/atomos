// SPDX-License-Identifier: Apache-2.0

//! Frames out of a confined helper (decisions 0247 §3 and 0254 §4): the
//! one way a helper hands pixels to its parent. A frame crosses as the
//! descriptor of a memory file, never as bytes on the channel, and the
//! protocol has a side for each process.
//!
//! **The helper** makes the memory with `memfd_create(2)`, asking for
//! `MFD_ALLOW_SEALING` -- without it a memory file starts with
//! `F_SEAL_SEAL` set and takes no seal -- and `MFD_CLOEXEC`. It writes the
//! frame's bytes into it with `write(2)` and then adds, by one
//! `F_ADD_SEALS` of `fcntl(2)`, the four seals of file sealing:
//! `F_SEAL_SHRINK` and `F_SEAL_GROW`, so that its size stays; `F_SEAL_WRITE`,
//! so that no byte changes; and `F_SEAL_SEAL`, so that the set itself
//! stays. The kernel refuses `F_SEAL_WRITE` with `EBUSY` while the memory
//! has a shared writable mapping; this module maps nothing -- the crate
//! has no `unsafe` (§3), and `atomos-syscall` wraps no `mmap(2)` -- so it
//! never has one. Writing costs a copy of the frame.
//!
//! **The parent** asks the kernel for the memory's seals (`F_GET_SEALS`)
//! and its size (`fstat(2)`) before it reads a byte, and takes it only
//! with all four seals set and a size of exactly the frame's stride times
//! its height. Seals belong to the memory, not to a descriptor: whatever
//! the helper still holds -- a helper its input took over included -- it
//! can no longer change what the parent checked, so the parent checks
//! once and may then map the memory read-only, without a copy, for as long
//! as it shows the frame. A descriptor of anything but a memory file has
//! no seals to read (`EINVAL`) and is refused.
//!
//! The decode helper's pictures and the PDF renderer's tiles take this
//! way, and no other.
//!
//! ```
//! use atomos_confinement::frame;
//!
//! // The helper's side: two rows of three bytes, sealed.
//! let memory = frame::sealed(&[1, 2, 3, 4, 5, 6])?;
//! // The parent's side: held to a stride of three and a height of two.
//! let checked = frame::checked(memory, 3, 2)?;
//! assert_eq!(checked.length(), 6);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::fs::File;
use std::io::{self, Write as _};

use atomos_syscall::fs::{
    MemfdFlags, SealFlags, fcntl_add_seals, fcntl_get_seals, fstat, memfd_create,
};
use atomos_syscall_process::Errno;

/// The four seals of file sealing (`fcntl(2)`), which a frame's memory
/// carries all of: no shrinking, no growing, no writing, no change of the
/// seals.
pub const SEALS: SealFlags = SealFlags::SHRINK
    .union(SealFlags::GROW)
    .union(SealFlags::WRITE)
    .union(SealFlags::SEAL);

/// The name `/proc/<pid>/fd` shows for a frame's memory file.
const NAME: &str = "atomos-frame";

/// The helper's side: a memory file holding `pixels`, every one of
/// [`SEALS`] set.
///
/// # Errors
///
/// What the kernel answered where the memory could not be made, written or
/// sealed.
pub fn sealed(pixels: &[u8]) -> Result<File, io::Error> {
    let flags = MemfdFlags::ALLOW_SEALING | MemfdFlags::CLOEXEC;
    let mut memory = File::from(memfd_create(NAME, flags)?);
    memory.write_all(pixels)?;
    fcntl_add_seals(&memory, SEALS)?;
    Ok(memory)
}

/// Why the parent refused a frame's memory.
#[derive(Debug, thiserror::Error)]
pub enum Breach {
    /// A seal of [`SEALS`] is not set.
    #[error("its memory is not sealed against every change")]
    Unsealed,
    /// Its size is not the frame's stride times its height.
    #[error("its memory holds {length} bytes where its stride times its height are {expected}")]
    Length {
        /// Its size.
        length: u64,
        /// The frame's stride times its height.
        expected: u64,
    },
    /// The kernel told neither its seals nor its size: no memory file.
    #[error("its memory's seals and length could not be read")]
    State(#[source] io::Error),
}

/// A frame's memory the parent took: every seal set, and exactly its
/// stride times its height long. Only [`checked`] makes one, so that
/// holding one is knowing that no process can change the memory and that
/// every row is in it.
#[derive(Debug)]
pub struct Sealed {
    memory: File,
    length: u64,
}

impl Sealed {
    /// The memory file.
    #[must_use]
    pub fn memory(&self) -> &File {
        &self.memory
    }

    /// Its size in bytes, the stride times the height it was checked for.
    #[must_use]
    pub fn length(&self) -> u64 {
        self.length
    }
}

/// The parent's side, before it reads a byte: `memory` taken as a frame of
/// `height` rows of `stride` bytes.
///
/// # Errors
///
/// [`Breach::State`] where the kernel tells neither its seals nor its
/// size; [`Breach::Unsealed`] where a seal of [`SEALS`] is not set;
/// [`Breach::Length`] where its size is other than `stride` times
/// `height`.
pub fn checked(memory: File, stride: u32, height: u32) -> Result<Sealed, Breach> {
    let (seals, length) = asked(&memory).map_err(|errno| Breach::State(io::Error::from(errno)))?;
    if !seals.contains(SEALS) {
        return Err(Breach::Unsealed);
    }
    let expected = u64::from(stride) * u64::from(height);
    if length == expected {
        Ok(Sealed { memory, length })
    } else {
        Err(Breach::Length { length, expected })
    }
}

/// The seals the kernel says `memory` has, and its size -- asked together,
/// so that a descriptor of no memory file is refused once, at its seals.
fn asked(memory: &File) -> Result<(SealFlags, u64), Errno> {
    let seals = fcntl_get_seals(memory)?;
    let size = u64::try_from(fstat(memory)?.st_size).unwrap_or(u64::MAX);
    Ok((seals, size))
}
