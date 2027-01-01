// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! DMA-BUFs made of memory: `/dev/udmabuf` (`linux/udmabuf.h`) makes a
//! DMA-BUF of a memfd's pages, which a GPU's driver imports as it imports
//! one of its own -- what a client without a GPU of its own shares its
//! buffers with (libcamera's software ISP, Mesa's software rasteriser), and
//! what atomos's tests of the compositor's DMA-BUF import make their
//! buffers with.

use std::os::fd::{AsFd, AsRawFd as _, OwnedFd};

use atomos_syscall_process::Errno;

use crate::fs::{AtFlags, FileType, SeekFrom, StatxFlags};
use crate::raw;

/// The bytes `fd` holds, where it is an anonymous inode -- which a DMA-BUF
/// is, and no file system's file can be -- as `lseek(2)` to its end
/// answers; none for any other descriptor. A DMA-BUF answers with its size;
/// another anonymous inode with nought (an eventfd, measured) or none.
///
/// Asked in the one order that cannot wait on another process: first
/// `statx(2)` with `AT_STATX_DONT_SYNC`, which answers from the kernel's own
/// copy of the inode and never asks a FUSE or network file system's server,
/// and only for an inode of no type `lseek(2)`, which every anonymous
/// inode answers at once. A compositor asks this of every descriptor a
/// client hands it as a DMA-BUF, on the one loop that serves every client.
#[must_use]
pub fn length(fd: impl AsFd) -> Option<u64> {
    let fd = fd.as_fd();
    let status = crate::fs::statx(
        fd,
        "",
        AtFlags::EMPTY_PATH | AtFlags::STATX_DONT_SYNC,
        StatxFlags::TYPE,
    )
    .ok()?;
    let anonymous = FileType::from_raw_mode(u32::from(status.stx_mode)) == FileType::Unknown;
    anonymous.then(|| crate::fs::seek(fd, SeekFrom::End(0)).ok())?
}

/// `ioctl(UDMABUF_CREATE)`: a DMA-BUF of `size` bytes of `memfd`'s pages
/// from `offset`, made by `device` (`/dev/udmabuf`), its descriptor
/// close-on-exec. The kernel takes only a memfd sealed against shrinking
/// (`F_SEAL_SHRINK`) and not against writing, and a range of whole pages
/// inside it.
///
/// # Errors
///
/// What the kernel answered: [`Errno::INVAL`] for a range that is not whole
/// pages inside the memfd, or a memfd not sealed against shrinking;
/// [`Errno::NOTTY`] for a device that is no udmabuf.
pub fn udmabuf_create(
    device: impl AsFd,
    memfd: impl AsFd,
    offset: u64,
    size: u64,
) -> Result<OwnedFd, Errno> {
    let memfd = u32::try_from(memfd.as_fd().as_raw_fd()).map_err(|_| Errno::BADF)?;
    raw::dmabuf::udmabuf_create(
        device.as_fd(),
        &raw::dmabuf::UdmabufCreate {
            memfd,
            flags: raw::dmabuf::UDMABUF_FLAGS_CLOEXEC,
            offset,
            size,
        },
    )
}

/// Why a DMA-BUF of memory could not be made ([`udmabuf_pages`]).
#[derive(Debug, thiserror::Error)]
pub enum Unmade {
    /// The memory file, made or sealed: what the kernel answered.
    #[error("the memory file of the pages was not made")]
    Memory(#[source] Errno),
    /// The memory file's length could not be set.
    #[error("the memory file of the pages was not sized")]
    Sized(#[source] std::io::Error),
    /// `/dev/udmabuf` refused the pages.
    #[error("/dev/udmabuf made no DMA-BUF of the pages")]
    Refused(#[source] Errno),
}

/// Pages of memory shared as a DMA-BUF ([`udmabuf_pages`]).
#[derive(Debug)]
pub struct Pages {
    /// The memory file of the pages, sealed against shrinking alone: what
    /// is written to it is the DMA-BUF's content. Dropped, the DMA-BUF
    /// still holds the pages.
    pub memory: std::fs::File,
    /// The DMA-BUF of the pages.
    pub buffer: OwnedFd,
}

/// `size` bytes of memory -- whole pages -- and a DMA-BUF of them made by
/// `device` (`/dev/udmabuf`), the memory file sealed against shrinking
/// alone, as udmabuf takes one and refuses one sealed against writing
/// (`drivers/dma-buf/udmabuf.c`): what a client without a GPU of its own
/// shares its buffers as, and the one way the tests of atomos-wayland,
/// atomos-compositor and atomos-graphics and `atomos-wayland-harness` make
/// theirs.
///
/// # Errors
///
/// [`Unmade`], naming the step that failed.
#[expect(
    clippy::disallowed_methods,
    reason = "udmabuf takes a memory file sealed against shrinking and refuses one sealed against writing (drivers/dma-buf/udmabuf.c)"
)]
pub fn udmabuf_pages(device: impl AsFd, size: u64) -> Result<Pages, Unmade> {
    let memory = std::fs::File::from(
        crate::fs::memfd_create("udmabuf", crate::fs::MemfdFlags::ALLOW_SEALING)
            .map_err(Unmade::Memory)?,
    );
    memory.set_len(size).map_err(Unmade::Sized)?;
    crate::fs::fcntl_add_seals(&memory, crate::fs::SealFlags::SHRINK).map_err(Unmade::Memory)?;
    let buffer = udmabuf_create(device, &memory, 0, size).map_err(Unmade::Refused)?;
    Ok(Pages { memory, buffer })
}

/// The fences of `buffer`'s writers -- a GPU drawing into it -- which a
/// reader of it waits for, a display scanning it out among them, as one
/// sync file, close-on-exec (`DMA_BUF_IOCTL_EXPORT_SYNC_FILE` with
/// `DMA_BUF_SYNC_READ`, Linux 6.0): [`crate::sync_file::state`] says when
/// they signalled. A buffer no device writes has the kernel's stub fence,
/// signalled for good.
///
/// # Errors
///
/// What the kernel answered: [`Errno::NOTTY`] for a descriptor that is no
/// DMA-BUF.
pub fn export_write_fences(buffer: impl AsFd) -> Result<OwnedFd, Errno> {
    raw::dmabuf::export_sync_file(buffer.as_fd(), raw::dmabuf::SYNC_READ)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::fs::File;
    #[cfg(feature = "kms")]
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::FileExt as _;

    use atomos_syscall_process::Errno;

    use crate::fs::{self, AtFlags, FileType, MemfdFlags, SealFlags, SeekFrom, StatxFlags};
    use crate::raw::dmabuf::{EXPORT_SYNC_FILE, ExportSyncFile, UDMABUF_CREATE, UdmabufCreate};

    /// A memfd of `size` bytes, sealed against shrinking: what udmabuf
    /// takes.
    #[expect(
        clippy::disallowed_methods,
        reason = "udmabuf takes a memory file sealed against shrinking and refuses one sealed against writing (drivers/dma-buf/udmabuf.c)"
    )]
    fn pages(size: u64) -> File {
        let memfd =
            File::from(fs::memfd_create("udmabuf", MemfdFlags::ALLOW_SEALING).expect("a memfd"));
        memfd.set_len(size).expect("its size");
        fs::fcntl_add_seals(&memfd, SealFlags::SHRINK).expect("sealed");
        memfd
    }

    /// A DMA-BUF of `size` bytes of a memfd's pages: one no device writes.
    #[cfg(feature = "kms")]
    pub(crate) fn udmabuf(size: u64) -> OwnedFd {
        super::udmabuf_pages(device(), size)
            .expect("a DMA-BUF")
            .buffer
    }

    /// The writers' fences of `buffer`, a DMA-BUF, as a sync file. On a
    /// kernel without sync files -- the build VMs' cloud kernel answers
    /// `ENOTTY` -- the test fails saying where it runs: a test runs or
    /// fails, saying what installs what it lacks, and prints no skip of its
    /// own (CONTRIBUTING, "The allowed skips are held both ways").
    #[cfg(feature = "kms")]
    pub(crate) fn write_fences(buffer: impl std::os::fd::AsFd) -> OwnedFd {
        super::export_write_fences(buffer).unwrap_or_else(|errno| {
            panic!(
                "no sync file of a DMA-BUF ({}): the kms feature's tests run in a guest \
                 whose kernel has sync files (CONFIG_SYNC_FILE) -- Debian's own, as decision \
                 0157 and measurement 0143 run them -- never on a build machine, whose cloud \
                 kernel has none",
                atomos_error::said(&errno)
            )
        })
    }

    /// `/dev/udmabuf`, which the build machines give the group `kvm` the
    /// tests run in (udev's default rule).
    fn device() -> File {
        File::options()
            .read(true)
            .write(true)
            .open("/dev/udmabuf")
            .expect("/dev/udmabuf, which the test machines have")
    }

    #[test]
    fn the_request_and_its_structure_are_the_kernel_s() {
        // linux/udmabuf.h: four fields of 4, 4, 8 and 8 bytes, and
        // _IOW('u', 0x42, ...) of that size.
        assert_eq!(size_of::<UdmabufCreate>(), 24);
        assert_eq!(std::mem::offset_of!(UdmabufCreate, offset), 8);
        assert_eq!(UDMABUF_CREATE, 0x4018_7542);
        // linux/dma-buf.h: the flags and the descriptor, and
        // _IOWR('b', 2, ...) of their size.
        assert_eq!(size_of::<ExportSyncFile>(), 8);
        assert_eq!(EXPORT_SYNC_FILE, 0xc008_6202);
    }

    /// Needs a kernel with sync files (`CONFIG_SYNC_FILE`), which the build
    /// VMs' cloud kernel lacks: the `kms` feature's machine (decision 0157).
    #[cfg(feature = "kms")]
    #[test]
    fn a_dmabuf_hands_its_writers_fences_close_on_exec() {
        let fences = write_fences(udmabuf(4096));
        // The kernel makes it close-on-exec.
        assert!(
            crate::io::fcntl_getfd(&fences)
                .expect("its flags")
                .contains(crate::io::FdFlags::CLOEXEC)
        );
    }

    #[test]
    fn a_descriptor_that_is_no_dmabuf_has_no_writers_fences() {
        let memfd = pages(4096);
        assert_eq!(
            super::export_write_fences(&memfd).map(drop),
            Err(Errno::NOTTY)
        );
    }

    #[test]
    fn a_dmabuf_of_a_memfd_s_pages_is_their_size_and_an_anonymous_inode() {
        let memfd = pages(8192);
        memfd.write_all_at(b"pixels", 4096).expect("written");
        let buffer = super::udmabuf_create(device(), &memfd, 0, 8192).expect("a DMA-BUF");
        // dma_buf_llseek answers SEEK_END with the buffer's size alone.
        assert_eq!(fs::seek(&buffer, SeekFrom::End(0)), Ok(8192));
        assert_eq!(fs::seek(&buffer, SeekFrom::End(1)), Err(Errno::INVAL));
        // No file system's file: its inode has no type.
        let status = fs::statx(
            &buffer,
            "",
            AtFlags::EMPTY_PATH | AtFlags::STATX_DONT_SYNC,
            StatxFlags::TYPE,
        )
        .expect("asked");
        assert_eq!(
            FileType::from_raw_mode(u32::from(status.stx_mode)),
            FileType::Unknown
        );
        assert_eq!(super::length(&buffer), Some(8192));
    }

    #[test]
    fn a_file_has_no_dmabuf_s_length_and_another_anonymous_inode_has_nought() {
        // A memfd is a regular file of tmpfs, however long.
        let memfd = pages(8192);
        assert_eq!(super::length(&memfd), None);
        assert_eq!(
            super::length(File::open("/dev/null").expect("/dev/null")),
            None
        );
        // An eventfd is an anonymous inode, as a DMA-BUF is, and holds no
        // byte.
        let event =
            crate::event::eventfd(0, crate::event::EventfdFlags::empty()).expect("an eventfd");
        assert_eq!(super::length(&event), Some(0));
    }

    /// Verifies: M22.294. Technique: partition -- whole pages, a size of
    /// none, one the memory file cannot take, a device that is no udmabuf.
    /// Oracle: specification (`linux/udmabuf.h`; `length`'s own; fcntl(2)'s
    /// seals): a DMA-BUF of the size asked for beside its memory file,
    /// sealed against shrinking alone and written through, else the step
    /// that failed.
    #[test]
    fn pages_made_a_dmabuf_are_one_of_their_size_or_say_the_step_that_failed() {
        let pages = super::udmabuf_pages(device(), 8192).expect("a DMA-BUF");
        assert_eq!(super::length(&pages.buffer), Some(8192));
        assert_eq!(
            fs::fcntl_get_seals(&pages.memory).expect("its seals"),
            SealFlags::SHRINK
        );
        pages.memory.write_all_at(b"pixels", 4096).expect("written");
        let mut read = [0; 6];
        pages.memory.read_exact_at(&mut read, 4096).expect("read");
        assert_eq!(&read, b"pixels");
        assert!(matches!(
            super::udmabuf_pages(device(), 100),
            Err(super::Unmade::Refused(Errno::INVAL))
        ));
        assert!(matches!(
            super::udmabuf_pages(device(), u64::MAX),
            Err(super::Unmade::Sized(_))
        ));
        let null = File::open("/dev/null").expect("/dev/null");
        assert!(matches!(
            super::udmabuf_pages(&null, 4096),
            Err(super::Unmade::Refused(Errno::NOTTY))
        ));
    }

    #[test]
    fn a_range_of_no_whole_pages_or_an_unsealed_memfd_is_refused() {
        let memfd = pages(8192);
        assert_eq!(
            super::udmabuf_create(device(), &memfd, 0, 100).map(drop),
            Err(Errno::INVAL)
        );
        assert_eq!(
            super::udmabuf_create(device(), &memfd, 4096, 8192).map(drop),
            Err(Errno::INVAL)
        );
        let unsealed =
            File::from(fs::memfd_create("unsealed", MemfdFlags::ALLOW_SEALING).expect("a memfd"));
        unsealed.set_len(4096).expect("its size");
        assert!(super::udmabuf_create(device(), &unsealed, 0, 4096).is_err());
        // A device that is no udmabuf does not know the request.
        let null = File::open("/dev/null").expect("/dev/null");
        assert_eq!(
            super::udmabuf_create(&null, &memfd, 0, 4096).map(drop),
            Err(Errno::NOTTY)
        );
    }
}
