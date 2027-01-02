// SPDX-License-Identifier: Apache-2.0

//! A DMA-BUF of memory, as a client without a GPU of its own makes one:
//! a memfd's pages, sealed against shrinking, shared by `/dev/udmabuf`
//! ([`atomos_syscall::dmabuf::udmabuf_create`]) -- what the tests of the
//! compositor's DMA-BUF import, of the graphics crate's and of the Wayland
//! crate's linux-dmabuf hand over as a client's buffer, and the pieces
//! atomos-syscall's own tests of the request take. udmabuf takes a memfd
//! sealed against shrinking and refuses one sealed against writing
//! (`drivers/dma-buf/udmabuf.c`), so the memory stays the client's to write:
//! what it writes later is what the buffer holds, no byte copied.
//!
//! The build and test machines give the group `kvm` the tests run in
//! `/dev/udmabuf` (udev's default rule): a machine without it fails the
//! test, saying so, as a test that lacks what it needs does.

use std::fs::File;
use std::os::fd::OwnedFd;
use std::os::unix::fs::FileExt as _;

use atomos_syscall::fs::{MemfdFlags, SealFlags};

/// Bytes of a page, the unit udmabuf shares memory in.
pub const PAGE: u64 = 4096;

/// A client's buffer as udmabuf makes it: the memory it writes into, and
/// the DMA-BUF of its pages it hands over.
#[derive(Debug)]
pub struct Shared {
    /// The memfd, sealed against shrinking alone.
    pub memory: File,
    /// The DMA-BUF of the memfd's pages, close-on-exec.
    pub buffer: OwnedFd,
}

/// A memfd of `size` bytes, sealed against shrinking and against nothing
/// else: what udmabuf takes.
///
/// # Panics
///
/// Where the memfd cannot be made, sized or sealed: the test's failure.
#[must_use]
#[expect(
    clippy::disallowed_methods,
    reason = "udmabuf takes a memory file sealed against shrinking and refuses one sealed against writing (drivers/dma-buf/udmabuf.c)"
)]
pub fn pages(size: u64) -> File {
    let memory = File::from(
        atomos_syscall::fs::memfd_create("udmabuf", MemfdFlags::ALLOW_SEALING).expect("a memfd"),
    );
    memory.set_len(size).expect("its size");
    atomos_syscall::fs::fcntl_add_seals(&memory, SealFlags::SHRINK).expect("sealed");
    memory
}

/// `/dev/udmabuf`, opened to read and write, as the request needs it.
///
/// # Panics
///
/// Where the machine has no `/dev/udmabuf`, or gives the test no access to
/// it: the test's failure, saying which machines have it.
#[must_use]
pub fn device() -> File {
    File::options()
        .read(true)
        .write(true)
        .open("/dev/udmabuf")
        .expect("/dev/udmabuf, which the test machines have")
}

/// A buffer holding `bytes` at the start of the fewest whole pages that
/// hold them, one at least, the rest noughts: `bytes` written into the
/// memfd, then its pages shared as one DMA-BUF.
///
/// # Panics
///
/// Where the memfd cannot be made or written, or udmabuf refuses it: the
/// test's failure.
#[must_use]
pub fn shared(bytes: &[u8]) -> Shared {
    let size = u64::try_from(bytes.len())
        .expect("a length")
        .div_ceil(PAGE)
        .max(1)
        * PAGE;
    let memory = pages(size);
    memory.write_all_at(bytes, 0).expect("written");
    let buffer =
        atomos_syscall::dmabuf::udmabuf_create(device(), &memory, 0, size).expect("a DMA-BUF");
    Shared { memory, buffer }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::FileExt as _;

    use atomos_syscall::fs::SealFlags;

    use super::{PAGE, pages, shared};

    /// Verifies: roadmap M22.5 (linux-dmabuf, whose tests take these
    /// buffers). Technique: partition -- a memfd alone, needing no device.
    /// Oracle: specification -- `drivers/dma-buf/udmabuf.c` wants a memfd
    /// sealed against shrinking and refuses one sealed against writing; the
    /// function's doc seals against nothing else, growing and sealing among
    /// them; `ftruncate(2)` makes it as long as it was set.
    #[test]
    fn the_pages_are_sealed_against_shrinking_alone() {
        let memory = pages(2 * PAGE);
        assert_eq!(memory.metadata().expect("its length").len(), 2 * PAGE);
        let seals = atomos_syscall::fs::fcntl_get_seals(&memory).expect("its seals");
        assert!(seals.contains(SealFlags::SHRINK), "{seals:?}");
        assert!(
            !seals.intersects(SealFlags::WRITE | SealFlags::GROW | SealFlags::SEAL),
            "{seals:?}"
        );
    }

    /// Verifies: roadmap M22.5 (linux-dmabuf, whose tests take these
    /// buffers). Technique: boundary -- no byte, a page's bytes, one byte
    /// more. Oracle: specification -- `linux/udmabuf.h`: the DMA-BUF is the
    /// memfd's pages, as long as they are (`dma_buf_llseek` answers its
    /// end with its size), and the memory holds the bytes written at its
    /// start.
    #[test]
    fn a_buffer_is_the_fewest_whole_pages_that_hold_its_bytes() {
        for (length, whole) in [(0_usize, 1_u64), (4096, 1), (4097, 2)] {
            // No byte where a page begins repeats the one a page before.
            let bytes: Vec<u8> = (0..length)
                .map(|at| u8::try_from(at % 251).expect("below 251"))
                .collect();
            let client = shared(&bytes);
            assert_eq!(
                atomos_syscall::dmabuf::length(&client.buffer),
                Some(whole * PAGE),
                "{length} bytes"
            );
            assert_eq!(
                client.memory.metadata().expect("its length").len(),
                whole * PAGE
            );
            let mut held = vec![0; bytes.len()];
            client
                .memory
                .read_exact_at(&mut held, 0)
                .expect("read back");
            assert_eq!(held, bytes, "{length} bytes");
        }
    }
}
