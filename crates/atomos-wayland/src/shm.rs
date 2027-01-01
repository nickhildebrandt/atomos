// SPDX-License-Identifier: Apache-2.0

//! Follows `smithay`: `src/wayland/shm/handlers.rs`, `src/wayland/shm/mod.rs`;
//! how a pool is read is atomos's own.
//!
//! `wl_shm`: buffers in memory a client shares by a file descriptor.
//!
//! **A pool is read, never mapped** (desktop-quality US-6, rules R22.42).
//! Smithay -- like libwayland and wlroots -- maps a client's pool and
//! installs a process-wide `SIGBUS` handler, because a client may shrink the
//! file under the mapping and turn the compositor's next read into a fault;
//! the handler reads a thread-local inside a signal handler, which the
//! standard library does not promise to be safe, and needs `unsafe` code.
//! This module asks the file for the rows it needs with `pread(2)` instead:
//! a file shrunk under it gives a short read, which is the client's error
//! (`wl_shm.invalid_fd`, as libwayland says it), never a signal. A whole
//! 1920x1080 frame of a memfd costs 0.77 ms to read (p99 0.95 ms), where a
//! pool mapped once is copied in 0.20 ms (p99 0.25 ms), and mapped, copied
//! and unmapped each frame in 0.53 ms (`docs/desktop/ports/compositor.md`,
//! F-12): 5 % of a frame at 60 Hz, paid only for the damaged rows, against a
//! process-wide signal handler and `unsafe` code. Mapping a pool its client
//! sealed against shrinking (`F_SEAL_SHRINK`), which no signal can reach,
//! is the faster path a later block adds through `atomos-graphics` (D-5).
//!
//! **A pool is memory, and nothing else** (decision 0112, F-12). A read of
//! a pool runs on the compositor's one loop, so a file that can make a read
//! wait -- one on a FUSE mount its client made unprivileged, on NFS, a
//! FIFO, a device -- would freeze every client. A pool's descriptor is
//! taken only if it is a regular file of tmpfs or hugetlbfs -- a memfd, a
//! file under `/dev/shm` or a runtime directory -- whose reads copy pages
//! from memory, or from swap, and answer to no other process: a client's
//! `userfaultfd` watches its own mappings, never the file. It is asked in an
//! order that cannot wait either: first `fcntl(F_GET_SEALS)`, which the
//! kernel answers from the file itself, and for shmem and hugetlbfs files
//! alone, refusing pipes, sockets, FIFOs and devices, even on tmpfs, and
//! every other file system; only then `fstatfs(2)` and `fstat(2)`, which
//! would call into a FUSE daemon, but are never asked of its files. Anything
//! else is `wl_shm.invalid_fd`, which ends that client alone. A pool sealed
//! against shrinking cannot come short under a read; an unsealed one can,
//! and its short read ends its client, as above.
//!
//! **A pool is no larger than its file** (ST-7): checked when it is made and
//! each time it grows, where Smithay mapped whatever size the client named
//! and caught the fault later.
//!
//! **A pool's file is a descriptor its client has the compositor keep**,
//! counted with its DMA-BUF planes against [`crate::quota::DESCRIPTORS`]
//! ([`crate::descriptors`]): the pool keeps the descriptor as its request
//! handed it, its count with it, and a descriptor past the bound ends its
//! client with `wl_display.no_memory` as it comes, before any pool is asked
//! for.

use std::fs::File;
use std::os::fd::AsFd;
use std::os::unix::fs::FileExt;
use std::sync::Mutex;
use std::sync::atomic::AtomicUsize;

use atomos_syscall::fs::FileType;
use atomos_wayland_protocols::wayland::server::wl_buffer::WlBuffer;
use atomos_wayland_protocols::wayland::server::wl_shm::{self, WlShm};
use atomos_wayland_protocols::wayland::server::wl_shm_pool::{self, WlShmPool};
use atomos_wayland_server::protocol::WEnum;
use atomos_wayland_server::{
    Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, Make, New, Resource, Taken,
};
use atomos_wayland_server::{GlobalId, Kept};

use crate::geometry::{Buffer, Point, Rectangle, Size};
use crate::locking::locked;

/// The version of `wl_shm` served: 2, which lets a client release the
/// global.
pub const SHM_VERSION: u32 = 2;

/// The formats a buffer may have: the two every compositor must take, and
/// their byte-swapped kin that GL uploads without converting.
pub const FORMATS: [wl_shm::Format; 4] = [
    wl_shm::Format::Argb8888,
    wl_shm::Format::Xrgb8888,
    wl_shm::Format::Abgr8888,
    wl_shm::Format::Xbgr8888,
];

/// Bytes a pixel of every format of [`FORMATS`] takes.
pub const BYTES_PER_PIXEL: usize = 4;

/// The `wl_shm` global.
#[derive(Debug)]
pub struct ShmState {
    global: GlobalId,
}

impl ShmState {
    /// The global, made on `display`.
    #[must_use]
    pub fn new<D>(display: &DisplayHandle) -> Self
    where
        D: GlobalDispatch<WlShm, ()> + 'static,
    {
        Self {
            global: display.create_global::<D, WlShm, ()>(SHM_VERSION, ()),
        }
    }

    /// The global.
    #[must_use]
    pub fn global(&self) -> GlobalId {
        self.global.clone()
    }
}

/// A pool: the client's file, kept and counted, and the size it says the
/// pool has.
#[derive(Debug)]
pub struct PoolData {
    file: Kept<File>,
    size: Mutex<u64>,
}

/// tmpfs's magic number, as `linux/magic.h` writes it: memfds, `/dev/shm`.
const TMPFS_MAGIC: i128 = 0x0102_1994;

/// hugetlbfs's magic number: memfds of huge pages.
const HUGETLBFS_MAGIC: i128 = 0x9584_58f6;

/// The bits of a magic number. Each is 32 bits wide, which a 32-bit
/// `f_type` carries signed: hugetlbfs's would read negative there.
const MAGIC_BITS: i128 = 0xffff_ffff;

/// `fd`'s length, where it is memory: asked in the one order that cannot
/// wait (the module's documentation). Its seals come first, which the kernel
/// keeps for shmem and hugetlbfs files alone and answers from the file
/// itself; only then its file system and its kind.
pub(crate) fn memory(fd: &impl AsFd) -> Result<u64, Unheld> {
    atomos_syscall::fs::fcntl_get_seals(fd).map_err(|error| Unheld::NotMemory(error.into()))?;
    judged(
        atomos_syscall::fs::fstatfs(fd).map(|file_system| i128::from(file_system.f_type)),
        atomos_syscall::fs::fstat(fd).map(|status| {
            (
                FileType::from_raw_mode(status.st_mode),
                u64::try_from(status.st_size).unwrap_or_default(),
            )
        }),
    )
}

/// The verdict on a file whose seals could be read, given its file system's
/// magic (`f_type`, of whatever width) and its kind and length, as the kernel answered: its length, where
/// it lies on tmpfs or hugetlbfs and is a regular file. The seals already
/// promise both; this holds the promise to what the file says of itself.
fn judged(
    magic: Result<i128, atomos_syscall_process::Errno>,
    status: Result<(FileType, u64), atomos_syscall_process::Errno>,
) -> Result<u64, Unheld> {
    let magic = magic.map_err(|error| Unheld::Unmeasured(error.into()))? & MAGIC_BITS;
    if magic != TMPFS_MAGIC && magic != HUGETLBFS_MAGIC {
        return Err(Unheld::FileSystem(magic));
    }
    let (kind, length) = status.map_err(|error| Unheld::Unmeasured(error.into()))?;
    if kind != FileType::RegularFile {
        return Err(Unheld::NotRegular(kind));
    }
    Ok(length)
}

/// A buffer's place in its pool and how its pixels are laid out; checked
/// against the pool when the buffer was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    /// Where the first row begins, in bytes from the pool's start.
    pub offset: u64,
    /// The buffer's size in pixels.
    pub size: Size<Buffer>,
    /// Bytes from one row's start to the next's.
    pub stride: u64,
    /// How a pixel is laid out.
    pub format: wl_shm::Format,
}

impl Layout {
    /// The bytes [`read_rows`] reads of a buffer laid out so for `area`,
    /// a rectangle inside the buffer: whole rows from the first to the
    /// last that `area` touches, each [`Layout::stride`] bytes from the
    /// next, the last to the buffer's width, none for an area of no row --
    /// what a frame's reads are counted by before they are made.
    #[must_use]
    pub fn rows_length(&self, area: Rectangle<Buffer>) -> u64 {
        let rows = u64::try_from(area.size.height).unwrap_or_default();
        let row = u64::try_from(self.size.width).unwrap_or_default() * BYTES_PER_PIXEL as u64;
        rows.checked_sub(1).map_or(0, |between| {
            self.stride.saturating_mul(between).saturating_add(row)
        })
    }
}

/// What a `wl_buffer` of a pool carries.
#[derive(Debug)]
pub struct BufferData {
    pool: std::sync::Arc<PoolData>,
    layout: Layout,
    holds: AtomicUsize,
}

impl BufferData {
    /// The buffer's layout.
    #[must_use]
    pub fn layout(&self) -> Layout {
        self.layout
    }

    /// How many holds the buffer has ([`crate::compositor::Held`]).
    pub(crate) const fn holds(&self) -> &AtomicUsize {
        &self.holds
    }
}

atomos_error::error! {
    /// Why a buffer's geometry was refused.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Malformed {
        /// The width or height is not positive.
        #[error("a buffer of {0:?} is empty")]
        Empty(Size<Buffer>),
        /// The offset is negative.
        #[error("the offset {0} lies before the pool")]
        Offset(i32),
        /// A row's bytes do not fit into the stride.
        #[error("a stride of {stride} holds no row of {width} pixels")]
        Stride {
            /// The stride the client named.
            stride: i32,
            /// The width.
            width: i32,
        },
        /// The last row ends past the pool.
        #[error("the buffer ends at byte {end}, past the pool's {pool}")]
        Outside {
            /// Where its last byte ends.
            end: u64,
            /// The pool's size.
            pool: u64,
        },
    }
}

/// Checks a buffer's geometry against its pool's size: positive sizes, a
/// stride that holds a row, and every row inside the pool, counted so that
/// no input overflows. What `wl_shm_pool.create_buffer` asks, and what the
/// fuzz target `check_shm_buffer` drives.
///
/// # Errors
///
/// [`Malformed`], saying what does not fit.
pub fn check(
    offset: i32,
    width: i32,
    height: i32,
    stride: i32,
    pool: u64,
) -> Result<(u64, u64), Malformed> {
    if width <= 0 || height <= 0 {
        return Err(Malformed::Empty(Size::new(width, height)));
    }
    let start = u64::try_from(offset).map_err(|_| Malformed::Offset(offset))?;
    let row = u64::try_from(width).unwrap_or_default() * BYTES_PER_PIXEL as u64;
    let step = u64::try_from(stride).unwrap_or_default();
    if step < row {
        return Err(Malformed::Stride { stride, width });
    }
    let rows = u64::try_from(height).unwrap_or_default();
    // At most 2^31 rows of 2^31 bytes after an offset of 2^31: within u64.
    let end = start + step * (rows - 1) + row;
    if end > pool {
        return Err(Malformed::Outside { end, pool });
    }
    Ok((start, step))
}

atomos_error::error! {
    /// Why a buffer's pixels could not be read.
    #[derive(Debug)]
    pub enum Unreadable {
        /// The buffer is no shared-memory buffer of this crate's.
        #[error("the buffer is not a shared-memory buffer")]
        Foreign,
        /// The rectangle lies outside the buffer.
        #[error("{asked:?} lies outside the buffer of {size:?}")]
        Outside {
            /// What was asked.
            asked: Rectangle<Buffer>,
            /// The buffer's size.
            size: Size<Buffer>,
        },
        /// The file ended before the rows asked for: its client shrank it.
        #[error("the pool's file ends before byte {0}; its client shrank it")]
        Truncated(u64),
        /// The file could not be read.
        #[error("the pool's file could not be read")]
        Read(#[source] std::io::Error),
    }
}

/// The rows of `buffer` that hold `area` (the whole buffer where `None`),
/// read into `into`, which is reused so that a frame allocates nothing once
/// it is large enough: `into` then holds whole rows from the first to the
/// last that `area` touches, each [`Layout::stride`] bytes from the next.
/// Returns the buffer's layout and the rectangle the rows begin at.
///
/// A file shrunk under its pool ends the client with `wl_shm.invalid_fd`,
/// as libwayland does, and is [`Unreadable::Truncated`]; a file that cannot
/// be read ends it so too, and is [`Unreadable::Read`].
///
/// # Errors
///
/// [`Unreadable`].
pub fn read_rows(
    buffer: &WlBuffer,
    area: Option<Rectangle<Buffer>>,
    into: &mut Vec<u8>,
) -> Result<(Layout, Rectangle<Buffer>), Unreadable> {
    let data = buffer.data::<BufferData>().ok_or(Unreadable::Foreign)?;
    let layout = data.layout;
    let whole = Rectangle::from_size(layout.size);
    let asked = area.unwrap_or(whole);
    let area = whole
        .intersection(asked)
        .filter(|inside| *inside == asked)
        .ok_or(Unreadable::Outside {
            asked,
            size: layout.size,
        })?;
    let first = u64::try_from(area.location.y).unwrap_or_default();
    let start = layout.offset + first * layout.stride;
    // The last row is read to the buffer's width, not the stride's end,
    // which may lie past the pool.
    let length = layout.rows_length(area);
    let length = usize::try_from(length).map_err(|_| Unreadable::Truncated(start + length))?;
    into.resize(length, 0);
    let mut done = 0;
    // What is still to be read: never empty while the loop runs.
    while let Some(rest) = into.get_mut(done..).filter(|rest| !rest.is_empty()) {
        match data.pool.file.get().read_at(rest, start + done as u64) {
            Ok(0) => {
                buffer.post_error(
                    wl_shm::Error::InvalidFd,
                    "the pool's file was shrunk under it",
                );
                return Err(Unreadable::Truncated(start + done as u64));
            }
            Ok(read) => done += read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => {
                // A pool its client handed opened for writing alone, or
                // memory with a hardware error: never readable, so its
                // client is ended, as a short read ends it, rather than
                // read again at every commit.
                buffer.post_error(
                    wl_shm::Error::InvalidFd,
                    "the pool's file could not be read",
                );
                return Err(Unreadable::Read(error));
            }
        }
    }
    Ok((
        layout,
        Rectangle::new(
            Point::new(0, area.location.y),
            Size::new(layout.size.width, area.size.height),
        ),
    ))
}

impl<D> GlobalDispatch<WlShm, (), D> for ShmState
where
    D: GlobalDispatch<WlShm, ()> + Dispatch<WlShm, ()> + Make<WlShm, ()> + 'static,
{
    fn bind(
        _state: &mut D,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<WlShm>,
        _global_data: &(),
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        let (shm, taken) = data_init.init(resource, ());
        for format in FORMATS {
            shm.format(format);
        }
        taken
    }
}

impl<D> Dispatch<WlShm, (), D> for ShmState
where
    D: Dispatch<WlShm, ()> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _shm: &WlShm,
        request: wl_shm::Request,
        _data: &(),
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            // Release: nothing is held for the global.
            wl_shm::Request::Release => {}
        }
    }
}

impl<D> Make<WlShm, (), D> for ShmState
where
    D: Dispatch<WlShmPool, std::sync::Arc<PoolData>>
        + Make<WlShmPool, std::sync::Arc<PoolData>>
        + 'static,
{
    fn make(
        _state: &mut D,
        _client: &Client,
        shm: &WlShm,
        making: wl_shm::Making,
        _data: &(),
        _handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        let wl_shm::Making::CreatePool { id, fd, size } = making;
        let Some(size) = u64::try_from(size).ok().filter(|size| *size > 0) else {
            return data_init.refuse_on(
                id,
                &shm.id(),
                wl_shm::Error::InvalidStride,
                "a pool's size must be positive",
            );
        };
        // The pool keeps the descriptor as the request handed it: counted
        // against its client for as long as the pool or a buffer of it
        // lives.
        let file = fd.map(File::from);
        match memory(file.get()).and_then(|length| holds(Ok(length), size)) {
            Ok(()) => {
                data_init
                    .init(
                        id,
                        std::sync::Arc::new(PoolData {
                            file,
                            size: Mutex::new(size),
                        }),
                    )
                    .1
            }
            Err(error) => data_init.refuse_on(
                id,
                &shm.id(),
                wl_shm::Error::InvalidFd,
                atomos_error::said(&error),
            ),
        }
    }
}

impl<D> Dispatch<WlShmPool, std::sync::Arc<PoolData>, D> for ShmState
where
    D: Dispatch<WlShmPool, std::sync::Arc<PoolData>> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        pool: &WlShmPool,
        request: wl_shm_pool::Request,
        data: &std::sync::Arc<PoolData>,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            wl_shm_pool::Request::Resize { size } => {
                let held = *locked(&data.size);
                let Ok(size) = u64::try_from(size) else {
                    pool.post_error(
                        wl_shm::Error::InvalidStride,
                        "a pool's size must be positive",
                    );
                    return;
                };
                if size < held {
                    pool.post_error(wl_shm::Error::InvalidStride, "a pool can only grow");
                    return;
                }
                match holds(length(data.file.get()), size) {
                    Ok(()) => *locked(&data.size) = size,
                    Err(error) => {
                        pool.post_error(wl_shm::Error::InvalidFd, atomos_error::said(&error));
                    }
                }
            }
            // Buffers made from the pool keep it.
            wl_shm_pool::Request::Destroy => {}
        }
    }
}

impl<D> Make<WlShmPool, std::sync::Arc<PoolData>, D> for ShmState
where
    D: Dispatch<WlBuffer, BufferData> + 'static,
{
    fn make(
        _state: &mut D,
        _client: &Client,
        pool: &WlShmPool,
        making: wl_shm_pool::Making,
        data: &std::sync::Arc<PoolData>,
        _handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        let wl_shm_pool::Making::CreateBuffer {
            id,
            offset,
            width,
            height,
            stride,
            format,
        } = making;
        let format = match format {
            WEnum::Value(format) if FORMATS.contains(&format) => format,
            _ => {
                return data_init.refuse_on(
                    id,
                    &pool.id(),
                    wl_shm::Error::InvalidFormat,
                    "the format is not offered",
                );
            }
        };
        let size = *locked(&data.size);
        match check(offset, width, height, stride, size) {
            Ok((offset, stride)) => {
                data_init
                    .init(
                        id,
                        BufferData {
                            pool: data.clone(),
                            layout: Layout {
                                offset,
                                size: Size::new(width, height),
                                stride,
                                format,
                            },
                            holds: AtomicUsize::new(0),
                        },
                    )
                    .1
            }
            Err(error) => data_init.refuse_on(
                id,
                &pool.id(),
                wl_shm::Error::InvalidStride,
                atomos_error::said(&error),
            ),
        }
    }
}

/// How long `file` is now, as its metadata says: asked only of a file
/// [`memory`] took, which answers from memory.
fn length(file: &File) -> Result<u64, std::io::Error> {
    file.metadata().map(|metadata| metadata.len())
}

atomos_error::error! {
    /// Why a pool's file does not hold the pool.
    #[derive(Debug)]
    pub(crate) enum Unheld {
        /// The file is shorter than the pool.
        #[error("a pool of {size} bytes in a file of {length}")]
        Short {
            /// The pool's size.
            size: u64,
            /// The file's length.
            length: u64,
        },
        /// The file's length, kind or file system could not be learnt.
        #[error("the pool's file could not be asked what it is")]
        Unmeasured(#[source] std::io::Error),
        /// The file is no memory a client shares: its seals cannot be read,
        /// which the kernel answers for shmem and hugetlbfs files alone.
        #[error(
            "the pool's file is not shared memory: only a memfd or a regular file of tmpfs or hugetlbfs is taken"
        )]
        NotMemory(#[source] std::io::Error),
        /// The file lies on another file system than tmpfs or hugetlbfs.
        #[error("the pool's file lies on a file system of magic {0:#x}, not tmpfs or hugetlbfs")]
        FileSystem(i128),
        /// The file is no regular file: a FIFO or a device on tmpfs.
        #[error("the pool's file is a {0:?}, not a regular file")]
        NotRegular(FileType),
    }
}

/// Whether a file of `length`, as its metadata answered, holds a pool of
/// `size` bytes; where not, why not.
fn holds(length: Result<u64, std::io::Error>, size: u64) -> Result<(), Unheld> {
    match length {
        Ok(length) if length >= size => Ok(()),
        Ok(length) => Err(Unheld::Short { size, length }),
        Err(error) => Err(Unheld::Unmeasured(error)),
    }
}

/// Delegates `wl_shm` and `wl_shm_pool` to [`ShmState`], and `wl_buffer`,
/// whose one request is its destructor, to [`crate::compositor::Inert`],
/// for the compositor's state type `$state`.
#[macro_export]
macro_rules! delegate_shm {
    ($state:ty) => {
        atomos_wayland_server::delegate_global_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_shm::WlShm: ()] => $crate::shm::ShmState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_shm::WlShm: ()] => $crate::shm::ShmState);
        atomos_wayland_server::delegate_make!($state: [atomos_wayland_protocols::wayland::server::wl_shm::WlShm: ()] => $crate::shm::ShmState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_shm_pool::WlShmPool: std::sync::Arc<$crate::shm::PoolData>] => $crate::shm::ShmState);
        atomos_wayland_server::delegate_make!($state: [atomos_wayland_protocols::wayland::server::wl_shm_pool::WlShmPool: std::sync::Arc<$crate::shm::PoolData>] => $crate::shm::ShmState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_buffer::WlBuffer: $crate::shm::BufferData] => $crate::compositor::Inert);
    };
}

#[cfg(test)]
mod tests {
    use atomos_syscall::fs::FileType;
    use atomos_syscall_process::Errno;
    use atomos_wayland_protocols::wayland::server::wl_shm::Format;

    use super::{HUGETLBFS_MAGIC, Layout, Malformed, TMPFS_MAGIC, Unheld, check, holds, judged};
    use crate::geometry::{Point, Rectangle, Size};

    /// A regular file of 64 bytes, as `fstat` answers.
    const REGULAR: (FileType, u64) = (FileType::RegularFile, 64);

    #[test]
    fn a_regular_file_of_tmpfs_or_hugetlbfs_is_memory() {
        assert_eq!(judged(Ok(TMPFS_MAGIC), Ok(REGULAR)).ok(), Some(64));
        assert_eq!(judged(Ok(HUGETLBFS_MAGIC), Ok(REGULAR)).ok(), Some(64));
        // hugetlbfs's magic as a 32-bit `f_type` carries it: negative.
        let signed = i32::from_ne_bytes(0x9584_58f6_u32.to_ne_bytes());
        assert!(signed < 0);
        assert_eq!(judged(Ok(i128::from(signed)), Ok(REGULAR)).ok(), Some(64));
    }

    #[test]
    fn a_file_of_another_file_system_is_no_memory() {
        // btrfs's magic, and FUSE's.
        for magic in [0x9123_683e, 0x6573_5546] {
            let error = judged(Ok(magic), Ok(REGULAR)).expect_err("not memory");
            let said = atomos_error::said(&error);
            assert!(
                matches!(error, Unheld::FileSystem(found) if found == magic),
                "{said}"
            );
        }
        assert_eq!(
            atomos_error::said(&judged(Ok(0x6573_5546), Ok(REGULAR)).expect_err("FUSE")),
            "the pool's file lies on a file system of magic 0x65735546, not tmpfs or hugetlbfs"
        );
    }

    #[test]
    fn a_fifo_or_device_on_tmpfs_is_no_memory() {
        for kind in [
            FileType::Fifo,
            FileType::CharacterDevice,
            FileType::Socket,
            FileType::Directory,
        ] {
            let error = judged(Ok(TMPFS_MAGIC), Ok((kind, 64))).expect_err("not a file");
            let said = atomos_error::said(&error);
            assert!(
                matches!(error, Unheld::NotRegular(found) if found == kind),
                "{said}"
            );
        }
        assert_eq!(
            atomos_error::said(
                &judged(Ok(TMPFS_MAGIC), Ok((FileType::Fifo, 0))).expect_err("a FIFO")
            ),
            "the pool's file is a Fifo, not a regular file"
        );
    }

    #[test]
    fn a_file_that_cannot_say_what_it_is_is_no_pool() {
        for error in [
            judged(Err(Errno::IO), Ok(REGULAR)).expect_err("no file system"),
            judged(Ok(TMPFS_MAGIC), Err(Errno::IO)).expect_err("no status"),
        ] {
            let said = atomos_error::said(&error);
            assert!(matches!(error, Unheld::Unmeasured(_)), "{said}");
            assert!(
                said.starts_with("the pool's file could not be asked what it is: "),
                "{said}"
            );
        }
    }

    #[test]
    fn a_buffer_that_fits_its_pool_is_taken() {
        assert_eq!(check(0, 2, 2, 8, 16), Ok((0, 8)));
        // The last row needs only the width, not the stride.
        assert_eq!(check(0, 2, 2, 12, 20), Ok((0, 12)));
        assert_eq!(check(4, 1, 1, 4, 8), Ok((4, 4)));
    }

    #[test]
    fn a_buffer_that_does_not_fit_is_refused_with_why() {
        assert_eq!(
            check(0, 0, 2, 8, 16),
            Err(Malformed::Empty(Size::new(0, 2)))
        );
        assert_eq!(
            check(0, 2, -1, 8, 16),
            Err(Malformed::Empty(Size::new(2, -1)))
        );
        assert_eq!(check(-4, 2, 2, 8, 16), Err(Malformed::Offset(-4)));
        assert_eq!(
            check(0, 2, 2, 7, 16),
            Err(Malformed::Stride {
                stride: 7,
                width: 2
            })
        );
        assert_eq!(
            check(0, 2, 2, -8, 16),
            Err(Malformed::Stride {
                stride: -8,
                width: 2
            })
        );
        assert_eq!(
            check(4, 2, 2, 8, 16),
            Err(Malformed::Outside { end: 20, pool: 16 })
        );
        // The largest numbers the wire can carry overflow nothing.
        assert!(matches!(
            check(i32::MAX, i32::MAX, i32::MAX, i32::MAX, u64::MAX),
            Err(Malformed::Stride { .. })
        ));
        assert!(matches!(
            check(i32::MAX, 1, i32::MAX, i32::MAX, 1 << 40),
            Err(Malformed::Outside { .. })
        ));
    }

    /// Verifies: M22.434. Technique: boundary -- no row, one row, every row, a
    /// stride past the row and the largest numbers a layout holds. Oracle:
    /// specification: whole rows from the first the area touches to its
    /// last, a stride apart, the last to the buffer's width alone.
    #[test]
    fn the_rows_an_area_touches_are_counted_whole_the_last_to_the_width() {
        let layout = Layout {
            offset: 4,
            size: Size::new(2, 3),
            stride: 12,
            format: Format::Argb8888,
        };
        let rows =
            |y, height| layout.rows_length(Rectangle::new(Point::new(1, y), Size::new(1, height)));
        // No row, none read; one row: its eight bytes of pixels, none of
        // its padding.
        assert_eq!(rows(1, 0), 0);
        assert_eq!(rows(1, 1), 8);
        // Every row: two strides and the last row's pixels.
        assert_eq!(rows(0, 3), 12 + 12 + 8);
        assert_eq!(layout.rows_length(Rectangle::from_size(layout.size)), 32);
        let largest = Layout {
            offset: 0,
            size: Size::new(i32::MAX, i32::MAX),
            stride: u64::MAX,
            format: Format::Argb8888,
        };
        assert_eq!(
            largest.rows_length(Rectangle::from_size(largest.size)),
            u64::MAX
        );
    }

    #[test]
    fn a_file_whose_length_is_unknown_holds_no_pool() {
        let unknown = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let cause = atomos_error::said(&unknown);
        let error = holds(Err(unknown), 1).expect_err("no length, no pool");
        let said = atomos_error::said(&error);
        assert!(matches!(error, Unheld::Unmeasured(_)), "{said}");
        // Said whole, the cause is told with it.
        assert!(
            said.starts_with("the pool's file could not be asked what it is: ")
                && said.contains(&cause),
            "{said}"
        );
        assert!(holds(Ok(8), 8).is_ok());
        let error = holds(Ok(7), 8).expect_err("a file too short");
        let said = atomos_error::said(&error);
        assert!(
            matches!(error, Unheld::Short { size: 8, length: 7 }),
            "{said}"
        );
        assert_eq!(said, "a pool of 8 bytes in a file of 7");
    }

    mod properties {
        //! What `check` takes lies inside its pool, row by row, whatever the
        //! client named.

        use proptest::prelude::*;

        use crate::shm::{BYTES_PER_PIXEL, check};

        /// A pool's size: small ones, where a buffer often does not fit,
        /// and any.
        fn pool() -> impl Strategy<Value = u64> {
            prop_oneof![0u64..4096, any::<u64>()]
        }

        /// A number of the wire: small ones, where a buffer often fits, and
        /// any.
        fn number() -> impl Strategy<Value = i32> {
            prop_oneof![-4i32..64, any::<i32>()]
        }

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]
            #[test]
            fn a_buffer_taken_lies_inside_its_pool(
                offset in number(),
                width in number(),
                height in number(),
                stride in number(),
                pool in pool(),
            ) {
                if let Ok((start, step)) = check(offset, width, height, stride, pool) {
                    prop_assert!(width > 0 && height > 0);
                    let row = u64::try_from(width).expect("positive") * BYTES_PER_PIXEL as u64;
                    let rows = u64::try_from(height).expect("positive");
                    prop_assert_eq!(start, u64::try_from(offset).expect("taken"));
                    prop_assert_eq!(step, u64::try_from(stride).expect("taken"));
                    prop_assert!(step >= row);
                    // Every row, the last read to the width alone, ends in
                    // the pool.
                    prop_assert!(start + step * (rows - 1) + row <= pool);
                }
            }
        }
    }
}
