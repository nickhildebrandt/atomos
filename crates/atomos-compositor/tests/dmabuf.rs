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
use std::rc::Rc;

use atomos_compositor::desktop::Drawn;
use atomos_compositor::headless::Headless;
use atomos_compositor::kms::scanout::{Buffer, Choice, Kind};
use atomos_compositor::paint::{self, View};
use atomos_compositor::scene::Painted;
use atomos_compositor::session::{Head, Rendered, Screen, Session};
use atomos_display_scale::Scale;
use atomos_graphics::{Colour, Size};
use atomos_journal::Priority;
use atomos_journal::message::compositor::{COMPOSITOR_BUFFER_REFUSED, COMPOSITOR_DMABUF_SERVED};
use atomos_monotonic::Now;
use atomos_syscall::fs::{MemfdFlags, SealFlags};
use atomos_wayland::compositor::COMPOSITOR_VERSION;
use atomos_wayland::geometry::{Point, Rectangle};
use atomos_wayland_protocols::linux_dmabuf::client::zwp_linux_buffer_params_v1::{
    self, Flags, ZwpLinuxBufferParamsV1,
};
use atomos_wayland_protocols::linux_dmabuf::client::zwp_linux_dmabuf_v1::{self, ZwpLinuxDmabufV1};
use atomos_wayland_server::ObjectId;
use wayland_client::protocol::{wl_buffer, wl_compositor, wl_registry};
use wayland_client::{Connection, Dispatch, EventQueue, QueueHandle};

use common::clock::Stepped;
use common::desktop::server_id;
use common::keyboard::us;
use common::world::{Feedback, HEIGHT, WIDTH, Window, World, frames, id, near, stepped_headless};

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
    served_on(screen, clock)
}

/// [`served`]'s world, on `screen`, whose clock is `clock`.
fn served_on<S: Screen + 'static>(
    screen: S,
    clock: Stepped,
) -> (World<S>, EventQueue<Shared>, Shared, ZwpLinuxDmabufV1) {
    let mut session = Session::new(screen, us(), None).expect("a session");
    let (priority, message, line) = session.serve_dmabuf();
    assert_eq!(
        (priority, message.id),
        (Priority::Info, COMPOSITOR_DMABUF_SERVED.id),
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
fn pump<S: Screen + 'static>(
    world: &mut World<S>,
    queue: &mut EventQueue<Shared>,
    shared: &mut Shared,
) {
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
            COMPOSITOR_BUFFER_REFUSED.id,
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

/// Verifies: R22.29, M22.827 (speed-r12-2, rule 4). Technique:
/// state-transition -- shown, covered and drawing twice, a frame of the
/// cover's, then uncovered. Oracle: specification -- a DMA-BUF buffer
/// nobody sees is not sampled: the buffer shown stays held while the new
/// ones wait, each replaced released at once; uncovered, the newest is
/// sampled, its pixels shown, and the one shown before released.
#[test]
fn a_covered_window_s_dmabufs_are_not_sampled_and_each_replaced_is_released() {
    let (mut world, mut queue, mut shared, dmabuf) = served();
    let pages = [0xffff_0000, 0xff00_ff00, 0xff00_00ff].map(shared_page);
    let [shown, first, newest] =
        [0, 1, 2].map(|page| buffer(&dmabuf, &queue, &pages[page].1, 128).1);
    let window = world.window();
    window.surface.attach(Some(&shown), 0, 0);
    window.surface.damage_buffer(0, 0, SIDE, SIDE);
    let frames = world.told.done.len();
    let _frame = window.surface.frame(&world.handle(), ());
    window.surface.commit();
    world.until(|told| told.done.len() > frames, "the frame drawn");
    // Covered whole by a window opaque by its region.
    let cover = world.window();
    let (width, height) = (
        i32::try_from(WIDTH).expect("a width"),
        i32::try_from(HEIGHT).expect("a height"),
    );
    let compositor: wl_compositor::WlCompositor = world.bind("wl_compositor", COMPOSITOR_VERSION);
    let region = compositor.create_region(&world.handle(), ());
    region.add(0, 0, width, height);
    let white = world.buffer(width, height, 0xffff_ffff);
    cover.surface.set_opaque_region(Some(&region));
    world.show(&cover.surface, width, height, 0xffff_ffff);
    pump(&mut world, &mut queue, &mut shared);
    assert_eq!(shared.released, 0, "the shown one held");
    for buffer in [&first, &newest] {
        window.surface.attach(Some(buffer), 0, 0);
        window.surface.damage_buffer(0, 0, SIDE, SIDE);
        window.surface.commit();
        pump(&mut world, &mut queue, &mut shared);
    }
    assert_eq!(
        shared.released, 1,
        "the first, replaced; the shown one held"
    );
    // A frame of the cover's: the newest is not sampled, so the one shown
    // before is still held.
    cover.surface.attach(Some(&white), 0, 0);
    cover.surface.damage_buffer(0, 0, 1, 1);
    let frames = world.told.done.len();
    let _frame = cover.surface.frame(&world.handle(), ());
    cover.surface.commit();
    world.until(|told| told.done.len() > frames, "the cover's frame");
    pump(&mut world, &mut queue, &mut shared);
    assert_eq!(shared.released, 1, "the newest waits, unsampled");
    let id = server_id(&world, &cover);
    world.session.desktop_mut().minimise(&id);
    world.until_session(
        |session| !session.desktop().wants_frame() && !session.desktop().is_animating(),
        "the window uncovered",
    );
    assert!(
        near(world.pixel(160, 120), [0, 0, 0xff, 0xff]),
        "the newest shown: {:?}",
        world.pixel(160, 120)
    );
    pump(&mut world, &mut queue, &mut shared);
    assert_eq!(shared.released, 2, "the one shown before, released");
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
            COMPOSITOR_BUFFER_REFUSED.id,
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

/// A headless screen that says its frames show the surface `scanned` from
/// its client's buffer as it is, as a display scanning it out does
/// ([`Screen::scanned_out`]).
#[derive(Debug)]
struct Scanning {
    inner: Headless,
    scanned: Option<ObjectId>,
}

impl Screen for Scanning {
    fn clock(&self) -> Rc<dyn Now> {
        self.inner.clock()
    }

    fn heads(&self) -> Vec<Head> {
        self.inner.heads()
    }

    fn renderer(&mut self) -> &mut atomos_graphics::Renderer {
        self.inner.renderer()
    }

    fn render(
        &mut self,
        head: usize,
        desktop: &mut atomos_compositor::desktop::Desktop,
        view: &View,
        interval_us: i64,
        presentation_us: Option<i64>,
    ) -> Result<Rendered, atomos_compositor::session::Error> {
        self.inner
            .render(head, desktop, view, interval_us, presentation_us)
    }

    fn painted(&self, head: usize) -> Painted {
        Painted {
            scanout: if self.scanned.is_some() {
                Choice::Scanout {
                    element: 0,
                    fourcc: AR24,
                }
            } else {
                Choice::Composite
            },
            ..self.inner.painted(head)
        }
    }

    fn scanned_out(&self, _head: usize) -> Option<ObjectId> {
        self.scanned.clone()
    }

    fn blank(&mut self) -> Result<(), atomos_compositor::session::Error> {
        self.inner.blank()
    }

    fn unblank(&mut self) {
        self.inner.unblank();
    }
}

/// `wp_presentation_feedback`'s `zero_copy` flag.
const ZERO_COPY: u32 = 0x8;

#[test]
fn a_dmabuf_shown_is_described_to_the_screen_held_by_it_and_its_feedback_says_no_copy() {
    let (inner, clock) = stepped_headless(WIDTH, HEIGHT, 60_000);
    let screen = Scanning {
        inner,
        scanned: None,
    };
    let (mut world, mut queue, mut shared, dmabuf) = served_on(screen, clock);
    let (_pages, exported) = shared_page(0xffff_0000);
    let (_params, buffer) = buffer(&dmabuf, &queue, &exported, 128);
    let window = world.window();
    let show = |world: &mut World<Scanning>| {
        window.surface.attach(Some(&buffer), 0, 0);
        window.surface.damage_buffer(0, 0, SIDE, SIDE);
        let frames = world.told.done.len();
        let _frame = window.surface.frame(&world.handle(), ());
        window.surface.commit();
        world.until(|told| told.done.len() > frames, "the frame drawn");
    };
    show(&mut world);
    let view = View {
        origin: Point::new(0, 0),
        scale: Scale::ONE,
        size: Size {
            width: WIDTH,
            height: HEIGHT,
        },
    };
    let kinds = |world: &World<Scanning>| {
        let (elements, kinds) = paint::elements_and_kinds(world.session.desktop(), &view);
        assert_eq!(elements.len(), kinds.len());
        kinds
    };
    let found = kinds(&world);
    let buffers: Vec<Buffer> = found
        .iter()
        .filter_map(|kind| match kind {
            Kind::Dmabuf(buffer) => Some(*buffer),
            _ => None,
        })
        .collect();
    let [shown] = buffers.as_slice() else {
        panic!("{found:?}");
    };
    assert_eq!(
        (shown.fourcc, shown.modifier, shown.size, shown.y_inverted),
        (
            AR24,
            0,
            Size {
                width: 32,
                height: 32
            },
            false
        )
    );
    let desktop = world.session.desktop();
    let (surface, held) = desktop.showing(shown.id).expect("the window shows it");
    assert_eq!(surface.protocol_id(), id(&window.surface));
    assert!(desktop.showing(shown.id + 1).is_none());
    // Told its scanout tranche and the default again: version 3 serves no
    // feedback, so its client hears nothing of either.
    desktop.tell_scanout(&surface, Some(&|_| true));
    desktop.tell_scanout(&surface, None);
    // What the compositor draws itself is its own.
    let fill = Drawn::Fill {
        rect: Rectangle::default(),
        colour: Colour {
            red: 0.0,
            green: 0.0,
            blue: 0.0,
            alpha: 1.0,
        },
    };
    assert_eq!(desktop.scanout_kind(&fill), Kind::Own);
    // A frame that shows it as it is: its feedback says no copy was made.
    world.session.screen().scanned = Some(surface);
    let _feedback = world.feedback(&window.surface);
    show(&mut world);
    world.until(|told| !told.feedback.is_empty(), "the frame presented");
    let [Feedback::Presented { flags, .. }] = world.told.feedback.as_slice() else {
        panic!("{:?}", world.told.feedback);
    };
    assert_eq!(flags & ZERO_COPY, ZERO_COPY, "{flags:#x}");
    // Counted as shown from a client's buffer, not as drawn.
    let statistics = world.session.statistics().said();
    assert!(
        statistics.contains(" shown from clients' buffers as they are, 0 composited instead"),
        "{statistics}"
    );
    // Shared memory takes its place: copied, and the DMA-BUF buffer stays
    // held as long as the display holds it.
    world.session.screen().scanned = None;
    world.show(&window.surface, SIDE, SIDE, 0xff00_00ff);
    assert!(kinds(&world).contains(&Kind::Copied));
    pump(&mut world, &mut queue, &mut shared);
    assert_eq!(shared.released, 0);
    drop(held);
    pump(&mut world, &mut queue, &mut shared);
    assert_eq!(shared.released, 1);
}

#[test]
fn a_single_pixel_of_opaque_black_is_no_picture_to_the_screen_and_another_colour_is_copied() {
    let (inner, clock) = stepped_headless(WIDTH, HEIGHT, 60_000);
    let screen = Scanning {
        inner,
        scanned: None,
    };
    let (mut world, _queue, _shared, _dmabuf) = served_on(screen, clock);
    let window = world.window();
    let view = View {
        origin: Point::new(0, 0),
        scale: Scale::ONE,
        size: Size {
            width: WIDTH,
            height: HEIGHT,
        },
    };
    let kinds =
        |world: &World<Scanning>| paint::elements_and_kinds(world.session.desktop(), &view).1;
    world.single_pixel(&window.surface, (SIDE, SIDE), common::motion::BLACK);
    let frames = world.told.done.len();
    let _frame = window.surface.frame(&world.handle(), ());
    window.surface.commit();
    world.until(|told| told.done.len() > frames, "the frame drawn");
    assert!(kinds(&world).contains(&Kind::Black), "{:?}", kinds(&world));
    let other = world.window();
    world.single_pixel(&other.surface, (SIDE, SIDE), common::motion::WHITE);
    let frames = world.told.done.len();
    let _frame = other.surface.frame(&world.handle(), ());
    other.surface.commit();
    world.until(|told| told.done.len() > frames, "the frame drawn");
    let found = kinds(&world);
    let black = found.iter().filter(|kind| **kind == Kind::Black).count();
    assert_eq!(black, 1, "{found:?}");
}
