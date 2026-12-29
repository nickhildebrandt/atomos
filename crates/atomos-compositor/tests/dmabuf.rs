// SPDX-License-Identifier: GPL-3.0-or-later

//! A client's DMA-BUFs on the screen: `zwp_linux_dmabuf_v1` served with
//! what the renderer imports, a buffer of real DMA-BUFs (`/dev/udmabuf`,
//! as a client without a GPU of its own makes them) imported when it is
//! made and sampled where it lies -- a write after it was shown is on the
//! screen at the next frame, with no byte copied -- and held until another
//! buffer takes its place, then released once however often it was
//! attached; a buffer the renderer refuses, and one destroyed before a
//! frame showed it, said.
//!
//! The headless screen draws with Mesa's software rasteriser on no DRM
//! device, so version 3 is served; version 5 and its feedback are
//! `atomos-wayland`'s tests', and a GPU's own buffers the laptop's.

mod common;

use std::fs::File;
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::fs::FileExt as _;

use atomos_compositor::session::Session;
use atomos_journal::Priority;
use atomos_journal::message::compositor::{COMPOSITOR_BUFFER_REFUSED, COMPOSITOR_DMABUF_SERVED};
use atomos_syscall::fs::{MemfdFlags, SealFlags};
use atomos_wayland_protocols::linux_dmabuf::client::zwp_linux_buffer_params_v1::{
    self, Flags, ZwpLinuxBufferParamsV1,
};
use atomos_wayland_protocols::linux_dmabuf::client::zwp_linux_dmabuf_v1::{self, ZwpLinuxDmabufV1};
use wayland_client::protocol::{wl_buffer, wl_registry};
use wayland_client::{Connection, Dispatch, EventQueue, QueueHandle};

use common::keyboard::us;
use common::world::{HEIGHT, WIDTH, Window, World, frames, near, stepped_headless};

/// `DRM_FORMAT_ARGB8888`.
const AR24: u32 = u32::from_le_bytes(*b"AR24");

/// The buffer's side: 32 rows of 128 bytes fill the one page of its
/// DMA-BUF.
const SIDE: i32 = 32;

/// What the client's DMA-BUF objects were told, on a queue of their own.
#[derive(Debug, Default)]
struct Shared {
    /// Each format and modifier the global told.
    modifiers: Vec<(u32, u64)>,
    /// How many buffers were made, and how many failed.
    created: usize,
    failed: usize,
    /// How many of the DMA-BUF buffers were released.
    released: usize,
}

impl Dispatch<wl_registry::WlRegistry, ()> for Shared {
    fn event(
        _state: &mut Self,
        _registry: &wl_registry::WlRegistry,
        _event: wl_registry::Event,
        (): &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        // The world's own registry keeps the globals.
    }
}

impl Dispatch<ZwpLinuxDmabufV1, ()> for Shared {
    fn event(
        shared: &mut Self,
        _dmabuf: &ZwpLinuxDmabufV1,
        event: zwp_linux_dmabuf_v1::Event,
        (): &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        if let zwp_linux_dmabuf_v1::Event::Modifier {
            format,
            modifier_hi,
            modifier_lo,
        } = event
        {
            shared.modifiers.push((
                format,
                u64::from(modifier_hi) << 32 | u64::from(modifier_lo),
            ));
        }
    }
}

impl Dispatch<ZwpLinuxBufferParamsV1, ()> for Shared {
    fn event(
        shared: &mut Self,
        _params: &ZwpLinuxBufferParamsV1,
        event: zwp_linux_buffer_params_v1::Event,
        (): &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        match event {
            zwp_linux_buffer_params_v1::Event::Created { .. } => shared.created += 1,
            zwp_linux_buffer_params_v1::Event::Failed => shared.failed += 1,
        }
    }

    wayland_client::event_created_child!(Shared, ZwpLinuxBufferParamsV1, [
        zwp_linux_buffer_params_v1::EVENT_CREATED_OPCODE => (wl_buffer::WlBuffer, ()),
    ]);
}

impl Dispatch<wl_buffer::WlBuffer, ()> for Shared {
    fn event(
        shared: &mut Self,
        _buffer: &wl_buffer::WlBuffer,
        _event: wl_buffer::Event,
        (): &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        shared.released += 1;
    }
}

/// One page of memory and a DMA-BUF of it made by `/dev/udmabuf` -- which
/// the test machines give the group `kvm` the tests run in -- every pixel
/// `pixel` (ARGB8888, as DRM counts it: its bytes blue, green, red, alpha).
#[expect(
    clippy::disallowed_methods,
    reason = "udmabuf takes a memory file sealed against shrinking and refuses one sealed against writing (drivers/dma-buf/udmabuf.c)"
)]
fn shared_page(pixel: u32) -> (File, OwnedFd) {
    let pages = File::from(
        atomos_syscall::fs::memfd_create("atomos-compositor-dmabuf", MemfdFlags::ALLOW_SEALING)
            .expect("a memfd"),
    );
    pages.set_len(4096).expect("a page");
    paint(&pages, pixel);
    atomos_syscall::fs::fcntl_add_seals(&pages, SealFlags::SHRINK).expect("sealed");
    let device = File::options()
        .read(true)
        .write(true)
        .open("/dev/udmabuf")
        .expect("/dev/udmabuf, which the test machines have");
    let exported =
        atomos_syscall::dmabuf::udmabuf_create(&device, &pages, 0, 4096).expect("a DMA-BUF");
    (pages, exported)
}

/// Every pixel of `pages` made `pixel`.
fn paint(pages: &File, pixel: u32) {
    pages
        .write_all_at(&pixel.to_le_bytes().repeat(1024), 0)
        .expect("painted");
}

/// The world, whose session served DMA-BUF buffers before its client came,
/// and the client's global, bound at version 3 on a queue of its own.
fn served() -> (World, EventQueue<Shared>, Shared, ZwpLinuxDmabufV1) {
    let (screen, clock) = stepped_headless(WIDTH, HEIGHT, 60_000);
    let mut session = Session::new(screen, us(), None).expect("a session");
    let (priority, message, line) = session.serve_dmabuf();
    assert_eq!(
        (priority, message.name),
        (Priority::Info, COMPOSITOR_DMABUF_SERVED.name),
        "{line}"
    );
    assert!(
        line.starts_with("DMA-BUF buffers are served (zwp_linux_dmabuf_v1 version 3): ")
            && line
                .ends_with(" formats and modifiers, on no DRM device, so clients draw in software"),
        "{line}"
    );
    let mut world = World::serving_stepped(session, clock);
    let (name, _, version) = world
        .told
        .globals
        .iter()
        .find(|(_, interface, _)| interface == "zwp_linux_dmabuf_v1")
        .cloned()
        .expect("the global offered");
    assert_eq!(version, 3);
    let queue = world.connection.new_event_queue::<Shared>();
    let registry = world.connection.display().get_registry(&queue.handle(), ());
    let dmabuf = registry.bind::<ZwpLinuxDmabufV1, (), Shared>(name, 3, &queue.handle(), ());
    let mut shared = Shared::default();
    let mut queue = queue;
    pump(&mut world, &mut queue, &mut shared);
    (world, queue, shared, dmabuf)
}

/// The world pumped, and the client's DMA-BUF objects told what came.
fn pump(world: &mut World, queue: &mut EventQueue<Shared>, shared: &mut Shared) {
    world.pump();
    queue.dispatch_pending(shared).expect("dispatched");
}

/// A buffer of `SIDE` x `SIDE` ARGB pixels in `exported`, rows `stride`
/// bytes apart, made at once.
fn buffer(
    dmabuf: &ZwpLinuxDmabufV1,
    queue: &EventQueue<Shared>,
    exported: &OwnedFd,
    stride: u32,
) -> (ZwpLinuxBufferParamsV1, wl_buffer::WlBuffer) {
    let params = dmabuf.create_params(&queue.handle(), ());
    params.add(exported.as_fd(), 0, 0, stride, 0, 0);
    let buffer = params.create_immed(SIDE, SIDE, AR24, Flags::empty(), &queue.handle(), ());
    (params, buffer)
}

#[test]
fn a_client_s_dmabuf_is_sampled_where_it_lies_and_held_until_another_takes_its_place() {
    let (mut world, mut queue, mut shared, dmabuf) = served();
    assert!(
        shared.modifiers.contains(&(AR24, 0)),
        "{:?}",
        shared.modifiers
    );
    let (pages, exported) = shared_page(0xffff_0000);
    let (_params, buffer) = buffer(&dmabuf, &queue, &exported, 128);
    let window = world.window();
    let show = |world: &mut World, buffer: &wl_buffer::WlBuffer| {
        window.surface.attach(Some(buffer), 0, 0);
        window.surface.damage_buffer(0, 0, SIDE, SIDE);
        let frames = world.told.done.len();
        let _frame = window.surface.frame(&world.handle(), ());
        window.surface.commit();
        world.until(|told| told.done.len() > frames, "the frame drawn");
    };
    show(&mut world, &buffer);
    // The window is centred: (144, 104) to (176, 136).
    assert!(
        near(world.pixel(160, 120), [0xff, 0, 0, 0xff]),
        "{:?}",
        world.pixel(160, 120)
    );
    // Written after it was shown, and committed again: the screen shows the
    // memory itself, never a copy of it.
    paint(&pages, 0xff00_ff00);
    show(&mut world, &buffer);
    assert!(
        near(world.pixel(160, 120), [0, 0xff, 0, 0xff]),
        "{:?}",
        world.pixel(160, 120)
    );
    pump(&mut world, &mut queue, &mut shared);
    assert_eq!(shared.released, 0, "held while it is shown");
    // A shared-memory buffer takes its place: the DMA-BUF buffer is the
    // client's again.
    world.show(&window.surface, SIDE, SIDE, 0xff00_00ff);
    assert!(
        near(world.pixel(160, 120), [0, 0, 0xff, 0xff]),
        "{:?}",
        world.pixel(160, 120)
    );
    pump(&mut world, &mut queue, &mut shared);
    assert_eq!(shared.released, 1);
    // Shown again, then taken away: released again.
    show(&mut world, &buffer);
    window.surface.attach(None, 0, 0);
    window.surface.commit();
    pump(&mut world, &mut queue, &mut shared);
    assert_eq!(shared.released, 2);
    let said = world.session.take_said();
    assert!(said.is_empty(), "{said:?}");
}

#[test]
fn a_refused_buffer_fails_and_is_said_once_of_each_client() {
    let (mut world, mut queue, mut shared, dmabuf) = served();
    let (_pages, exported) = shared_page(0xffff_0000);
    let mut made = |world: &mut World, shared: &mut Shared, stride: u32| {
        let params = dmabuf.create_params(&queue.handle(), ());
        params.add(exported.as_fd(), 0, 0, stride, 0, 0);
        params.create(SIDE, SIDE, AR24, Flags::empty());
        pump(world, &mut queue, shared);
    };
    // Rows of 64 or 96 bytes, where 32 pixels take 128: inside the DMA-BUF
    // as the protocol counts it, but not as the format lays its rows out.
    // The first refusal is said, and no other of the client's -- not after
    // a buffer imported between them either.
    for stride in [64, 96, 128, 64, 96] {
        made(&mut world, &mut shared, stride);
    }
    assert_eq!((shared.created, shared.failed), (1, 4));
    // Another client's first refusal is said too.
    let mut guest = world.guest();
    let (name, _, _) = world
        .told
        .globals
        .iter()
        .find(|(_, interface, _)| interface == "zwp_linux_dmabuf_v1")
        .cloned()
        .expect("the global offered");
    world.as_guest(&mut guest, |world| {
        let theirs = world.connection.new_event_queue::<Shared>();
        let registry = world
            .connection
            .display()
            .get_registry(&theirs.handle(), ());
        let dmabuf = registry.bind::<ZwpLinuxDmabufV1, (), Shared>(name, 3, &theirs.handle(), ());
        for stride in [96, 64] {
            let params = dmabuf.create_params(&theirs.handle(), ());
            params.add(exported.as_fd(), 0, 0, stride, 0, 0);
            params.create(SIDE, SIDE, AR24, Flags::empty());
        }
        world.pump();
    });
    let said = common::named(world.session.take_said());
    let refused = |row: &str| {
        (
            Priority::Warning,
            COMPOSITOR_BUFFER_REFUSED.name,
            format!(
                "a client's DMA-BUF buffer was refused: plane 0's stride of {row} bytes is shorter than its row of 128"
            ),
        )
    };
    assert_eq!(said, [refused("64"), refused("96")]);
    assert!(!world.told.ended);
}

#[test]
fn a_synchronised_subsurface_s_cache_keeps_a_dmabuf_shown_until_its_parent_shows_another() {
    let (mut world, mut queue, mut shared, dmabuf) = served();
    let (_red, exported) = shared_page(0xffff_0000);
    let (_green, other) = shared_page(0xff00_ff00);
    let (_params, shown) = buffer(&dmabuf, &queue, &exported, 128);
    let (_later_params, later) = buffer(&dmabuf, &queue, &other, 128);
    // A window of 64 x 64, centred: (128, 88) to (192, 152); the
    // subsurface at its corner, synchronised.
    let window = world.shown(64, 64, 0xff00_00ff);
    let (child, subsurface) = world.subsurface(&window.surface, 0, 0);
    subsurface.set_sync();
    let parent_drawn = |world: &mut World| {
        window.surface.damage_buffer(0, 0, 64, 64);
        let frames = world.told.done.len();
        let _frame = window.surface.frame(&world.handle(), ());
        window.surface.commit();
        world.until(|told| told.done.len() > frames, "the frame drawn");
    };
    child.attach(Some(&shown), 0, 0);
    child.damage_buffer(0, 0, SIDE, SIDE);
    child.commit();
    parent_drawn(&mut world);
    assert!(
        near(world.pixel(140, 100), [0xff, 0, 0, 0xff]),
        "{:?}",
        world.pixel(140, 100)
    );
    // Two commits wait in the subsurface's cache: the buffer shown again,
    // then another. Merging them lets go of the first's hold, not of the
    // buffer on the screen.
    child.attach(Some(&shown), 0, 0);
    child.commit();
    child.attach(Some(&later), 0, 0);
    child.damage_buffer(0, 0, SIDE, SIDE);
    child.commit();
    pump(&mut world, &mut queue, &mut shared);
    assert_eq!(shared.released, 0, "held while it is shown");
    // The parent applies them: the other is shown, the first released once.
    parent_drawn(&mut world);
    assert!(
        near(world.pixel(140, 100), [0, 0xff, 0, 0xff]),
        "{:?}",
        world.pixel(140, 100)
    );
    pump(&mut world, &mut queue, &mut shared);
    assert_eq!(shared.released, 1);
    let said = world.session.take_said();
    assert!(said.is_empty(), "{said:?}");
}

#[test]
fn one_dmabuf_on_two_windows_is_released_once_after_both_let_it_go() {
    let (mut world, mut queue, mut shared, dmabuf) = served();
    let (_pages, exported) = shared_page(0xffff_0000);
    let (_params, buffer) = buffer(&dmabuf, &queue, &exported, 128);
    let drawn = |world: &mut World, window: &Window| {
        window.surface.damage_buffer(0, 0, SIDE, SIDE);
        let frames = world.told.done.len();
        let _frame = window.surface.frame(&world.handle(), ());
        window.surface.commit();
        world.until(|told| told.done.len() > frames, "the frame drawn");
    };
    let one = world.window();
    let other = world.window();
    for window in [&one, &other] {
        window.surface.attach(Some(&buffer), 0, 0);
        drawn(&mut world, window);
    }
    // One window shows another buffer: the other window still samples it.
    world.show(&one.surface, SIDE, SIDE, 0xff00_00ff);
    pump(&mut world, &mut queue, &mut shared);
    assert_eq!(shared.released, 0, "the other window still shows it");
    // The other takes it away: released, once.
    other.surface.attach(None, 0, 0);
    other.surface.commit();
    pump(&mut world, &mut queue, &mut shared);
    assert_eq!(shared.released, 1);
    let said = world.session.take_said();
    assert!(said.is_empty(), "{said:?}");
}

#[test]
fn a_buffer_attached_again_and_replaced_before_a_frame_is_released_once() {
    let (mut world, mut queue, mut shared, dmabuf) = served();
    let (_pages, exported) = shared_page(0xffff_0000);
    let (_params, buffer) = buffer(&dmabuf, &queue, &exported, 128);
    let window = world.window();
    let drawn = |world: &mut World| {
        window.surface.damage_buffer(0, 0, SIDE, SIDE);
        let frames = world.told.done.len();
        let _frame = window.surface.frame(&world.handle(), ());
        window.surface.commit();
        world.until(|told| told.done.len() > frames, "the frame drawn");
    };
    window.surface.attach(Some(&buffer), 0, 0);
    drawn(&mut world);
    // Sampled, and held.
    assert!(
        near(world.pixel(160, 120), [0xff, 0, 0, 0xff]),
        "{:?}",
        world.pixel(160, 120)
    );
    pump(&mut world, &mut queue, &mut shared);
    assert_eq!(shared.released, 0);
    // Committed again, and a shared-memory buffer committed after it in the
    // same exchange, before a frame read either: the DMA-BUF buffer is
    // still sampled until the frame shows the other, and then released --
    // once, though two commits attached it.
    window.surface.attach(Some(&buffer), 0, 0);
    window.surface.commit();
    let other = world.buffer(SIDE, SIDE, 0xff00_00ff);
    window.surface.attach(Some(&other), 0, 0);
    drawn(&mut world);
    assert!(
        near(world.pixel(160, 120), [0, 0, 0xff, 0xff]),
        "{:?}",
        world.pixel(160, 120)
    );
    pump(&mut world, &mut queue, &mut shared);
    assert_eq!(shared.released, 1);
    let said = world.session.take_said();
    assert!(said.is_empty(), "{said:?}");
}

#[test]
fn a_surface_unmapped_or_destroyed_lets_its_dmabuf_go_once() {
    let (mut world, mut queue, mut shared, dmabuf) = served();
    let (_pages, exported) = shared_page(0xffff_0000);
    let (_params, buffer) = buffer(&dmabuf, &queue, &exported, 128);
    let shown_and_attached_again = |world: &mut World, window: &Window| {
        window.surface.attach(Some(&buffer), 0, 0);
        window.surface.damage_buffer(0, 0, SIDE, SIDE);
        let frames = world.told.done.len();
        let _frame = window.surface.frame(&world.handle(), ());
        window.surface.commit();
        world.until(|told| told.done.len() > frames, "the frame drawn");
        assert!(
            near(world.pixel(160, 120), [0xff, 0, 0, 0xff]),
            "{:?}",
            world.pixel(160, 120)
        );
        window.surface.attach(Some(&buffer), 0, 0);
        window.surface.commit();
    };
    // Shown, committed again, and taken away before a frame read it: the
    // commit and the frame held the one buffer, released once.
    let window = world.window();
    shown_and_attached_again(&mut world, &window);
    window.surface.attach(None, 0, 0);
    window.surface.commit();
    pump(&mut world, &mut queue, &mut shared);
    assert_eq!(shared.released, 1);
    // Shown in another window, committed again, and its surface destroyed:
    // once more.
    let window = world.window();
    shown_and_attached_again(&mut world, &window);
    window.toplevel.destroy();
    window.xdg_surface.destroy();
    window.surface.destroy();
    pump(&mut world, &mut queue, &mut shared);
    assert_eq!(shared.released, 2);
    let said = world.session.take_said();
    assert!(said.is_empty(), "{said:?}");
    assert!(!world.told.ended);
}

#[test]
fn a_buffer_destroyed_before_a_frame_showed_it_is_said_and_the_window_stays() {
    let (mut world, mut queue, mut shared, dmabuf) = served();
    let (_pages, exported) = shared_page(0xffff_0000);
    let (_params, buffer) = buffer(&dmabuf, &queue, &exported, 128);
    let window = world.window();
    window.surface.attach(Some(&buffer), 0, 0);
    window.surface.damage_buffer(0, 0, SIDE, SIDE);
    let since = frames(&world.session);
    let _frame = window.surface.frame(&world.handle(), ());
    window.surface.commit();
    buffer.destroy();
    world.until_session(|session| frames(session) > since, "the frame passed");
    // Nothing of it shown, nobody sees it: its callback waits.
    assert_eq!(world.session.desktop().unexposed_callbacks(), 1);
    pump(&mut world, &mut queue, &mut shared);
    let said = common::named(world.session.take_said());
    assert_eq!(
        said,
        [(
            Priority::Warning,
            COMPOSITOR_BUFFER_REFUSED.name,
            String::from(
                "a surface's buffer was not shown: its client destroyed it before it was shown"
            )
        )]
    );
    assert!(!world.told.ended);
}

#[test]
fn a_dmabuf_committed_again_repaints_what_its_damage_says_and_nothing_without_it() {
    // A client says by its damage what it drew (`wl_surface.damage_buffer`):
    // a DMA-BUF buffer committed again repaints its damage, which the scene
    // takes as the texture's next revision, and nothing where the commit
    // damaged nothing, whatever its memory holds by then.
    let (mut world, queue, _shared, dmabuf) = served();
    let (pages, exported) = shared_page(0xffff_0000);
    let (_params, buffer) = buffer(&dmabuf, &queue, &exported, 128);
    let window = world.window();
    let commit = |world: &mut World, damaged: bool| {
        window.surface.attach(Some(&buffer), 0, 0);
        if damaged {
            window.surface.damage_buffer(0, 0, SIDE, SIDE);
        }
        let frames = world.told.done.len();
        let _frame = window.surface.frame(&world.handle(), ());
        window.surface.commit();
        world.until(|told| told.done.len() > frames, "the frame answered");
    };
    let red = [0xff, 0, 0, 0xff];
    let green = [0, 0xff, 0, 0xff];
    commit(&mut world, true);
    assert!(
        near(world.pixel(160, 120), red),
        "{:?}",
        world.pixel(160, 120)
    );
    // Drawn into, and committed without damage: nothing is repainted.
    paint(&pages, 0xff00_ff00);
    commit(&mut world, false);
    assert!(
        near(world.pixel(160, 120), red),
        "{:?}",
        world.pixel(160, 120)
    );
    // Committed with its damage: repainted from the memory as it is.
    commit(&mut world, true);
    assert!(
        near(world.pixel(160, 120), green),
        "{:?}",
        world.pixel(160, 120)
    );
}
