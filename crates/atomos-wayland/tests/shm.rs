// SPDX-License-Identifier: Apache-2.0

//! `wl_shm` over the wire: pools checked against their files, buffers
//! checked against their pools, pixels read back with `pread`, and each way
//! a read or a pool fails.

mod common;

use std::fs::File;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::os::unix::fs::FileExt;
use std::os::unix::net::UnixStream;

use atomos_syscall::fs::{FileType, MemfdFlags, Mode, OFlags, SealFlags};
use atomos_syscall_process::Errno;
use atomos_wayland::geometry::{Point, Rectangle, Size};
use atomos_wayland::shm::{self, BufferData, FORMATS, Layout, Unreadable};
use atomos_wayland_protocols::wayland::server::wl_buffer::WlBuffer;
use atomos_wayland_server::ObjectId;
use atomos_wayland_server::Resource;
use wayland_client::WEnum;
use wayland_client::protocol::wl_shm::{self, WlShm};
use wayland_client::protocol::wl_shm_pool::WlShmPool;

use common::client::Event;
use common::{World, memory};

/// `wl_shm.error`'s codes, as wayland.xml numbers them.
const INVALID_FORMAT: u32 = 0;
const INVALID_STRIDE: u32 = 1;
const INVALID_FD: u32 = 2;

/// tmpfs's and hugetlbfs's magic numbers, as `linux/magic.h` writes them.
const TMPFS_MAGIC: i128 = 0x0102_1994;
const HUGETLBFS_MAGIC: i128 = 0x9584_58f6;

/// A pool over a file whose bytes count up from nought, `size` of them.
fn counting(world: &mut World, size: i32) -> (WlShmPool, File) {
    let (pool, file) = world.pool(size);
    let bytes: Vec<u8> = (0..size)
        .map(|byte| u8::try_from(byte % 256).expect("a byte"))
        .collect();
    file.write_all_at(&bytes, 0)
        .expect("the pool's bytes written");
    (pool, file)
}

/// A buffer of 2 by 3 pixels, 4 bytes into a counting pool, its rows 12
/// bytes apart: rows at 4, 16 and 28, each 8 bytes long.
fn spaced(world: &mut World) -> (WlBuffer, File) {
    let (pool, file) = counting(world, 36);
    let buffer = pool.create_buffer(4, 2, 3, 12, wl_shm::Format::Argb8888, &world.queue(), ());
    world.pump();
    (world.on_server(&buffer), file)
}

#[test]
fn binding_shm_offers_the_four_formats() {
    let mut world = World::new();
    let _shm: WlShm = world.bind(2);
    let formats: Vec<u32> = world
        .heard()
        .into_iter()
        .filter_map(|event| match event {
            Event::Format(WEnum::Value(format)) => Some(format as u32),
            _ => None,
        })
        .collect();
    let offered: Vec<u32> = FORMATS.iter().map(|format| *format as u32).collect();
    assert_eq!(formats, offered);
    assert_ne!(
        world.server.shm.global(),
        world.server.compositor.compositor_global()
    );
}

#[test]
fn a_buffer_that_fits_is_read_back_row_by_row() {
    let mut world = World::new();
    let (buffer, _file) = spaced(&mut world);
    let layout = buffer
        .data::<BufferData>()
        .expect("a buffer of a pool")
        .layout();
    assert_eq!(
        layout,
        Layout {
            offset: 4,
            size: Size::new(2, 3),
            stride: 12,
            format: atomos_wayland_protocols::wayland::server::wl_shm::Format::Argb8888,
        }
    );
    let mut into = Vec::new();
    let (read, rows) = shm::read_rows(&buffer, None, &mut into).expect("the whole buffer read");
    assert_eq!(read, layout);
    assert_eq!(rows, Rectangle::new(Point::new(0, 0), Size::new(2, 3)));
    // Three rows, the last read only to the buffer's width.
    assert_eq!(into, (4..36).collect::<Vec<u8>>());
    // What a frame counts before it reads is what is read.
    assert_eq!(layout.rows_length(rows), 32);
    // The rows a rectangle touches, whole: the second, from the left edge.
    let area = Rectangle::new(Point::new(1, 1), Size::new(1, 1));
    let (_, rows) = shm::read_rows(&buffer, Some(area), &mut into).expect("one row read");
    assert_eq!(rows, Rectangle::new(Point::new(0, 1), Size::new(2, 1)));
    assert_eq!(into, (16..24).collect::<Vec<u8>>());
    assert_eq!(layout.rows_length(area), 8);
    world.assert_served();
}

#[test]
fn a_rectangle_outside_the_buffer_is_not_read() {
    let mut world = World::new();
    let (buffer, _file) = spaced(&mut world);
    let mut into = Vec::new();
    for asked in [
        Rectangle::new(Point::new(0, 0), Size::new(3, 1)),
        Rectangle::new(Point::new(0, 2), Size::new(1, 2)),
        Rectangle::new(Point::new(0, 0), Size::new(0, 0)),
    ] {
        let refused = shm::read_rows(&buffer, Some(asked), &mut into).expect_err("outside");
        assert!(
            matches!(refused, Unreadable::Outside { asked: said, size } if said == asked && size == Size::new(2, 3)),
            "{}",
            atomos_error::said(&refused)
        );
    }
    let refused = shm::read_rows(
        &buffer,
        Some(Rectangle::new(Point::new(0, 0), Size::new(3, 1))),
        &mut into,
    )
    .expect_err("outside");
    assert_eq!(
        atomos_error::said(&refused),
        "3x1 at (0, 0) lies outside the buffer of 2x3"
    );
}

#[test]
fn a_file_shrunk_under_its_pool_ends_only_its_client_with_invalid_fd() {
    let mut world = World::new();
    let mut neighbour = world.neighbour();
    let (buffer, file) = spaced(&mut world);
    file.set_len(20).expect("the file shrunk");
    let mut into = Vec::new();
    // The read comes back, short: no signal, no wait.
    let refused = shm::read_rows(&buffer, None, &mut into).expect_err("the file is too short");
    assert!(
        matches!(refused, Unreadable::Truncated(20)),
        "{}",
        atomos_error::said(&refused)
    );
    assert_eq!(
        world.assert_refused("wl_buffer", INVALID_FD),
        "the pool's file was shrunk under it"
    );
    assert_ended(&world);
    world.assert_neighbour_served(&mut neighbour);
}

/// Asserts that the server let the world's client go.
fn assert_ended(world: &World) {
    assert!(
        world
            .kept
            .reason
            .lock()
            .expect("the reason's lock")
            .is_some(),
        "the client is still held"
    );
}

/// A pool of `size` bytes over `fd`, made by a client of a display that
/// serves a second: what it was told, after asserting that it alone was
/// ended, with `wl_shm.invalid_fd`.
fn refused_alone(fd: BorrowedFd<'_>, size: i32) -> String {
    let mut world = World::new();
    let mut neighbour = world.neighbour();
    let _pool = world.shm.create_pool(fd, size, &world.queue(), ());
    let said = world.assert_refused("wl_shm", INVALID_FD);
    assert_ended(&world);
    world.assert_neighbour_served(&mut neighbour);
    said
}

/// What a client is told of a pool's file that is no shared memory, before
/// the kernel's own reason.
const NOT_MEMORY: &str = "the pool's file is not shared memory: only a memfd or a regular file of tmpfs or hugetlbfs is taken: ";

#[test]
fn a_file_of_a_disk_file_system_ends_only_its_client_with_invalid_fd() {
    // What a FUSE mount or NFS would hand: a regular file whose length
    // fits the pool, on a file system that could make a read wait.
    let file = tempfile::tempfile_in(env!("CARGO_TARGET_TMPDIR")).expect("a file");
    file.set_len(64).expect("the file sized");
    let magic = atomos_syscall::fs::fstatfs(&file)
        .expect("its file system")
        .f_type;
    assert_ne!(
        i128::from(magic),
        TMPFS_MAGIC,
        "the test needs its target directory on a disk file system"
    );
    let said = refused_alone(file.as_fd(), 64);
    assert!(said.starts_with(NOT_MEMORY), "{said}");
}

#[test]
fn a_pipe_a_socket_a_fifo_or_a_device_ends_only_its_client() {
    let (reader, _writer) = std::io::pipe().expect("a pipe");
    let (socket, _peer) = UnixStream::pair().expect("a socket pair");
    // A FIFO on tmpfs itself: its file system is right, its kind is not, and
    // a read of it would wait for a writer.
    let directory = tempfile::TempDir::new_in("/dev/shm").expect("a directory on tmpfs");
    let path = directory.path().join("fifo");
    atomos_syscall::fs::mknodat(
        atomos_syscall::fs::CWD,
        &path,
        FileType::Fifo,
        Mode::RUSR | Mode::WUSR,
        0,
    )
    .expect("a FIFO");
    let fifo = atomos_syscall::fs::open(&path, OFlags::RDONLY | OFlags::NONBLOCK, Mode::empty())
        .expect("the FIFO opened");
    let null = File::open("/dev/null").expect("/dev/null");
    // procfs, whose files say they are empty: refused for what they are,
    // before their length is asked.
    let status = File::open("/proc/self/status").expect("a file of procfs");
    for fd in [
        reader.as_fd(),
        socket.as_fd(),
        fifo.as_fd(),
        null.as_fd(),
        status.as_fd(),
    ] {
        let said = refused_alone(fd, 16);
        assert!(said.starts_with(NOT_MEMORY), "{said}");
    }
}

#[test]
fn a_regular_file_of_dev_shm_is_taken_as_a_pool() {
    let mut world = World::new();
    let file = tempfile::tempfile_in("/dev/shm").expect("a file on tmpfs");
    file.set_len(16).expect("the file sized");
    assert_eq!(
        i128::from(
            atomos_syscall::fs::fstatfs(&file)
                .expect("its file system")
                .f_type
        ),
        TMPFS_MAGIC
    );
    let pool = world.shm.create_pool(file.as_fd(), 16, &world.queue(), ());
    let buffer = pool.create_buffer(0, 2, 2, 8, wl_shm::Format::Xrgb8888, &world.queue(), ());
    world.pump();
    let buffer: WlBuffer = world.on_server(&buffer);
    let mut into = Vec::new();
    shm::read_rows(&buffer, None, &mut into).expect("the pool read");
    assert_eq!(into, vec![0; 16]);
    world.assert_served();
}

#[test]
fn a_memfd_of_huge_pages_is_taken_as_a_pool() {
    let mut world = World::new();
    // One huge page; none need be reserved, as a hole reads as noughts.
    let size = 2 << 20;
    let file = File::from(
        atomos_syscall::fs::memfd_create("atomos-wayland-test", MemfdFlags::HUGETLB)
            .expect("a memfd of huge pages"),
    );
    file.set_len(size).expect("the memfd sized");
    assert_eq!(
        i128::from(
            atomos_syscall::fs::fstatfs(&file)
                .expect("its file system")
                .f_type
        ) & 0xffff_ffff,
        HUGETLBFS_MAGIC
    );
    let size = i32::try_from(size).expect("a size");
    let pool = world
        .shm
        .create_pool(file.as_fd(), size, &world.queue(), ());
    let buffer = pool.create_buffer(0, 2, 2, 8, wl_shm::Format::Xrgb8888, &world.queue(), ());
    world.pump();
    let buffer: WlBuffer = world.on_server(&buffer);
    let mut into = Vec::new();
    shm::read_rows(&buffer, None, &mut into).expect("the pool read");
    assert_eq!(into, vec![0; 16]);
    world.assert_served();
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a pool sealed against shrinking alone, as a client seals the memory it keeps drawing into"
)]
fn a_memfd_sealed_against_shrinking_is_taken_and_cannot_come_short() {
    let mut world = World::new();
    let mut neighbour = world.neighbour();
    let (buffer, file) = spaced(&mut world);
    atomos_syscall::fs::fcntl_add_seals(&file, SealFlags::SHRINK).expect("the memfd sealed");
    // The client can no longer shrink it, so no read of it comes short.
    assert_eq!(
        file.set_len(20).map_err(|error| error.raw_os_error()),
        Err(Some(Errno::PERM.raw_os_error()))
    );
    let mut into = Vec::new();
    shm::read_rows(&buffer, None, &mut into).expect("the whole buffer read");
    assert_eq!(into, (4..36).collect::<Vec<u8>>());
    world.assert_served();
    world.assert_neighbour_served(&mut neighbour);
}

#[test]
fn a_file_that_cannot_be_read_ends_only_its_client_with_invalid_fd() {
    let mut world = World::new();
    let mut neighbour = world.neighbour();
    let file = memory(16);
    // The same memory opened anew, written only: the compositor cannot read
    // what it was handed.
    let written = File::options()
        .write(true)
        .open(format!("/proc/self/fd/{}", file.as_raw_fd()))
        .expect("the memfd opened to write");
    let pool = world
        .shm
        .create_pool(written.as_fd(), 16, &world.queue(), ());
    let buffer = pool.create_buffer(0, 2, 2, 8, wl_shm::Format::Xrgb8888, &world.queue(), ());
    world.pump();
    let buffer: WlBuffer = world.on_server(&buffer);
    let refused = shm::read_rows(&buffer, None, &mut Vec::new()).expect_err("unreadable");
    assert!(
        matches!(refused, Unreadable::Read(_)),
        "{}",
        atomos_error::said(&refused)
    );
    // Said whole: what could not be done, then the system's own reason.
    let said = atomos_error::said(&refused);
    assert!(
        said.starts_with("the pool's file could not be read: "),
        "{said}"
    );
    assert_eq!(
        world.assert_refused("wl_buffer", INVALID_FD),
        "the pool's file could not be read"
    );
    assert_ended(&world);
    world.assert_neighbour_served(&mut neighbour);
}

#[test]
fn a_buffer_of_another_kind_is_not_read() {
    let world = World::new();
    let foreign = WlBuffer::from_id(&world.handle(), ObjectId::null()).expect("an inert buffer");
    let refused = shm::read_rows(&foreign, None, &mut Vec::new()).expect_err("foreign");
    assert!(
        matches!(refused, Unreadable::Foreign),
        "{}",
        atomos_error::said(&refused)
    );
    assert_eq!(
        atomos_error::said(&refused),
        "the buffer is not a shared-memory buffer"
    );
}

#[test]
fn a_pool_of_no_size_is_invalid_stride() {
    let mut world = World::new();
    let file = memory(16);
    let _pool = world.shm.create_pool(file.as_fd(), 0, &world.queue(), ());
    assert_eq!(
        world.assert_refused("wl_shm", INVALID_STRIDE),
        "a pool's size must be positive"
    );
}

#[test]
fn a_pool_larger_than_its_file_is_invalid_fd() {
    let mut world = World::new();
    let file = memory(8);
    let _pool = world.shm.create_pool(file.as_fd(), 9, &world.queue(), ());
    assert_eq!(
        world.assert_refused("wl_shm", INVALID_FD),
        "a pool of 9 bytes in a file of 8"
    );
}

#[test]
fn a_format_not_offered_is_invalid_format() {
    let mut world = World::new();
    let (pool, _file) = world.pool(16);
    let _buffer = pool.create_buffer(0, 2, 2, 8, wl_shm::Format::Rgb565, &world.queue(), ());
    world.assert_refused("wl_shm_pool", INVALID_FORMAT);
}

#[test]
fn a_buffer_that_does_not_fit_is_invalid_stride_with_why() {
    let mut world = World::new();
    let (pool, _file) = world.pool(16);
    let _buffer = pool.create_buffer(0, 1, 1, 3, wl_shm::Format::Argb8888, &world.queue(), ());
    assert_eq!(
        world.assert_refused("wl_shm_pool", INVALID_STRIDE),
        "a stride of 3 holds no row of 1 pixels"
    );
}

#[test]
fn a_pool_grows_within_its_file_and_takes_buffers_there() {
    let mut world = World::new();
    let (pool, file) = counting(&mut world, 16);
    file.set_len(64).expect("the file grown");
    pool.resize(64);
    let buffer = pool.create_buffer(32, 2, 2, 8, wl_shm::Format::Abgr8888, &world.queue(), ());
    world.pump();
    let buffer: WlBuffer = world.on_server(&buffer);
    let mut into = Vec::new();
    shm::read_rows(&buffer, None, &mut into).expect("read past the first size");
    assert_eq!(into, vec![0; 16]);
    // The pool released and the global with it: the buffer keeps both.
    pool.destroy();
    world.shm.release();
    world.pump();
    shm::read_rows(&buffer, None, &mut into).expect("read after its pool went");
    world.assert_served();
}

#[test]
fn a_pool_that_shrinks_is_invalid_stride() {
    let mut world = World::new();
    let (pool, _file) = world.pool(16);
    pool.resize(8);
    assert_eq!(
        world.assert_refused("wl_shm_pool", INVALID_STRIDE),
        "a pool can only grow"
    );
}

#[test]
fn a_pool_of_a_negative_size_is_invalid_stride() {
    let mut world = World::new();
    let (pool, _file) = world.pool(16);
    pool.resize(-1);
    assert_eq!(
        world.assert_refused("wl_shm_pool", INVALID_STRIDE),
        "a pool's size must be positive"
    );
}

#[test]
fn a_pool_grown_past_its_file_is_invalid_fd() {
    let mut world = World::new();
    let (pool, _file) = world.pool(16);
    pool.resize(17);
    assert_eq!(
        world.assert_refused("wl_shm_pool", INVALID_FD),
        "a pool of 17 bytes in a file of 16"
    );
}

#[test]
fn a_destroyed_buffer_ends_nothing() {
    let mut world = World::new();
    let (pool, _file) = world.pool(16);
    let buffer = pool.create_buffer(0, 2, 2, 8, wl_shm::Format::Xbgr8888, &world.queue(), ());
    world.pump();
    let held: WlBuffer = world.on_server(&buffer);
    buffer.destroy();
    world.pump();
    assert!(!held.is_alive());
    world.assert_served();
}
