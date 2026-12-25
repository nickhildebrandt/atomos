// SPDX-License-Identifier: Apache-2.0

//! ext-session-lock-v1 over the wire, from the lock role's client: a lock
//! accepted and told `locked` only when the compositor says, one lock at a
//! time, an unlock only after `locked`, a lock that goes without unlocking
//! leaving the session locked, and each lock surface held to the configure
//! it acknowledged.

mod common;

use atomos_display_scale::Scale;
use atomos_wayland::access::Access;
use atomos_wayland::geometry::Size;
use atomos_wayland::output::State;
use atomos_wayland::quota;
use atomos_wayland::session_lock::SessionLockHandler;
use atomos_wayland_protocols::ext_session_lock::client::ext_session_lock_manager_v1::ExtSessionLockManagerV1;
use atomos_wayland_protocols::ext_session_lock::client::ext_session_lock_surface_v1::{
    self, ExtSessionLockSurfaceV1,
};
use atomos_wayland_protocols::ext_session_lock::client::ext_session_lock_v1::{
    self, ExtSessionLockV1,
};
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::wayland::server::wl_output::{self, WlOutput as ServerOutput};
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface as ServerSurface;
use wayland_client::Proxy;
use wayland_client::protocol::wl_output::WlOutput;
use wayland_client::protocol::wl_surface::WlSurface;
use wayland_server::backend::DisconnectReason;
use wayland_server::{Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, New};

use common::World;
use common::client::Event;
use common::server::{Quiet, Server};

/// `ext_session_lock_v1.error`'s codes.
const INVALID_DESTROY: u32 = 0;
const INVALID_UNLOCK: u32 = 1;
const ROLE: u32 = 2;
const DUPLICATE_OUTPUT: u32 = 3;
const ALREADY_CONSTRUCTED: u32 = 4;

/// `ext_session_lock_surface_v1.error`'s codes.
const COMMIT_BEFORE_FIRST_ACK: u32 = 0;
const NULL_BUFFER: u32 = 1;
const DIMENSIONS_MISMATCH: u32 = 2;
const INVALID_SERIAL: u32 = 3;

/// `wl_display.error.implementation`.
const IMPLEMENTATION: u32 = 3;

/// The tests' screen, in logical pixels.
const SCREEN: (i32, i32) = (1920, 1080);

/// A world whose client is the lock role's, with the manager and the
/// output bound.
struct Locking {
    world: World,
    manager: ExtSessionLockManagerV1,
    output: WlOutput,
}

impl Locking {
    fn new() -> Self {
        let mut world = World::served_as(Access::Shell(ShellRole::Lock));
        let manager = world.bind::<ExtSessionLockManagerV1>(1);
        let output = world.bind::<WlOutput>(1);
        world.heard();
        Self {
            world,
            manager,
            output,
        }
    }

    /// A lock asked for.
    fn lock(&mut self) -> ExtSessionLockV1 {
        let lock = self.manager.lock(&self.world.queue(), ());
        self.world.pump();
        lock
    }

    /// A lock asked for, accepted and told `locked`.
    fn locked(&mut self) -> ExtSessionLockV1 {
        let lock = self.lock();
        let locker = self.world.server.lockers.last().expect("a lock").clone();
        assert!(locker.send_locked());
        self.world.pump();
        lock
    }

    /// A lock surface of `lock` on the output, and the serial and size of
    /// its first configure.
    fn lock_surface(
        &mut self,
        lock: &ExtSessionLockV1,
    ) -> (WlSurface, ExtSessionLockSurfaceV1, u32, (u32, u32)) {
        let surface = self.world.surface();
        let lock_surface = lock.get_lock_surface(&surface, &self.output, &self.world.queue(), ());
        let events = self.world.heard();
        let (serial, size) = lock_configures(&events, &lock_surface)
            .last()
            .copied()
            .expect("a first configure, at once");
        (surface, lock_surface, serial, size)
    }

    /// A buffer of the screen's size, attached and committed on `surface`.
    fn show(&mut self, surface: &WlSurface, width: i32, height: i32) {
        let buffer = self.world.buffer(width, height);
        surface.attach(Some(&buffer), 0, 0);
        surface.commit();
        self.world.pump();
    }
}

/// The client of `world` ended by the compositor, as its connection's end
/// would end it: the display cleans up after the next thing the client
/// sends, which a closed connection's end would be.
fn end_client<S: common::server::Served>(world: &mut World<S>) {
    world
        .handle()
        .backend_handle()
        .kill_client(world.client.id(), DisconnectReason::ConnectionClosed);
    let _callback = world.connection.display().sync(&world.queue(), ());
    world.pump();
}

/// Each configure `lock_surface` heard: its serial and size.
fn lock_configures(
    events: &[Event],
    lock_surface: &ExtSessionLockSurfaceV1,
) -> Vec<(u32, (u32, u32))> {
    events
        .iter()
        .filter_map(|event| match event {
            Event::LockSurface(
                id,
                ext_session_lock_surface_v1::Event::Configure {
                    serial,
                    width,
                    height,
                },
            ) if *id == lock_surface.id() => Some((*serial, (*width, *height))),
            _ => None,
        })
        .collect()
}

/// What `lock` heard, by name.
fn lock_heard(events: &[Event], lock: &ExtSessionLockV1) -> Vec<&'static str> {
    events
        .iter()
        .filter_map(|event| match event {
            Event::Lock(id, ext_session_lock_v1::Event::Locked) if *id == lock.id() => {
                Some("locked")
            }
            Event::Lock(id, ext_session_lock_v1::Event::Finished) if *id == lock.id() => {
                Some("finished")
            }
            _ => None,
        })
        .collect()
}

#[test]
fn a_lock_is_told_locked_only_when_the_compositor_says_and_unlocks_after() {
    let mut locking = Locking::new();
    let lock = locking.lock();
    // Accepted: the session is locked, but no frame was shown yet.
    assert!(locking.world.server.session_lock.is_locked());
    let events = locking.world.heard();
    assert_eq!(lock_heard(&events, &lock), Vec::<&str>::new());
    let locker = locking.world.server.lockers[0].clone();
    assert!(locker.is_active());
    assert!(!locker.is_locked_sent());
    assert_eq!(
        locking.world.server.session_lock.holder(),
        Some(locker.clone())
    );
    assert!(locker.send_locked());
    // Once only.
    assert!(!locker.send_locked());
    assert!(locker.is_locked_sent());
    let events = locking.world.heard();
    assert_eq!(lock_heard(&events, &lock), ["locked"]);
    lock.unlock_and_destroy();
    locking.world.assert_served();
    assert_eq!(locking.world.server.unlocks, 1);
    assert_eq!(locking.world.server.abandonments, 0);
    assert!(!locking.world.server.session_lock.is_locked());
    assert!(!locker.is_active());
    assert_eq!(locking.world.server.session_lock.holder(), None);
    // The manager's destructor leaves the session as it is.
    locking.manager.destroy();
    locking.world.assert_served();
}

#[test]
fn a_second_lock_while_one_holds_the_session_is_finished_at_once() {
    let mut locking = Locking::new();
    let first = locking.locked();
    locking.world.heard();
    let second = locking.lock();
    let events = locking.world.heard();
    assert_eq!(lock_heard(&events, &second), ["finished"]);
    assert_eq!(lock_heard(&events, &first), Vec::<&str>::new());
    // The compositor was never asked.
    assert_eq!(locking.world.server.lockers.len(), 1);
    second.destroy();
    locking.world.assert_served();
    assert!(locking.world.server.session_lock.is_locked());
}

#[test]
fn a_refused_lock_is_finished_and_can_be_neither_accepted_nor_told_locked() {
    let mut locking = Locking::new();
    locking.world.server.accept_locks = false;
    let lock = locking.lock();
    let locker = locking.world.server.lockers[0].clone();
    assert!(!locker.send_locked());
    locker.refuse();
    // Answered once.
    locker.refuse();
    assert!(!locker.accept());
    let events = locking.world.heard();
    assert_eq!(lock_heard(&events, &lock), ["finished"]);
    assert!(!locking.world.server.session_lock.is_locked());
    lock.destroy();
    locking.world.assert_served();
}

#[test]
fn a_lock_is_accepted_only_while_no_other_holds_the_session() {
    let mut locking = Locking::new();
    locking.world.server.accept_locks = false;
    let first_lock = locking.lock();
    let second_lock = locking.lock();
    let first = locking.world.server.lockers[0].clone();
    let second = locking.world.server.lockers[1].clone();
    assert!(first.accept());
    assert!(!second.accept());
    assert!(!second.is_active());
    assert!(first.is_active());
    // The lock that could not be accepted is answered, told `finished`,
    // whatever its handler does next; the one that holds is told nothing.
    let events = locking.world.heard();
    assert_eq!(lock_heard(&events, &second_lock), ["finished"]);
    assert_eq!(lock_heard(&events, &first_lock), Vec::<&str>::new());
    // Answered once.
    assert!(!second.accept());
    assert_eq!(
        lock_heard(&locking.world.heard(), &second_lock),
        Vec::<&str>::new()
    );
}

/// A `wl_output` global of none of the crate's outputs: what this
/// compositor never makes, to prove a lock surface on one ends its client
/// rather than leave the new object without its data.
struct Foreign;

impl GlobalDispatch<ServerOutput, Foreign> for Server {
    fn bind(
        _state: &mut Self,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<ServerOutput>,
        _global_data: &Foreign,
        data_init: &mut DataInit<'_, Self>,
    ) {
        data_init.init(resource, Foreign);
    }
}

impl Dispatch<ServerOutput, Foreign> for Server {
    fn request(
        _state: &mut Self,
        _client: &Client,
        _output: &ServerOutput,
        _request: wl_output::Request,
        _data: &Foreign,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, Self>,
    ) {
    }
}

#[test]
fn a_lock_surface_on_an_output_of_no_compositor_s_ends_its_client() {
    let mut locking = Locking::new();
    let _foreign = locking
        .world
        .handle()
        .create_global::<Server, ServerOutput, Foreign>(4, Foreign);
    locking.world.pump();
    let name = locking
        .world
        .heard
        .globals
        .iter()
        .filter(|global| global.interface == "wl_output")
        .map(|global| global.name)
        .max()
        .expect("the foreign output announced");
    let output: WlOutput = locking
        .world
        .registry
        .bind(name, 1, &locking.world.queue(), ());
    let lock = locking.locked();
    let surface = locking.world.surface();
    let _ = lock.get_lock_surface(&surface, &output, &locking.world.queue(), ());
    let message = locking.world.assert_refused("wl_display", IMPLEMENTATION);
    assert!(
        message.contains("none of this compositor's outputs"),
        "{message}"
    );
}

#[test]
fn an_unlock_before_locked_is_a_protocol_error() {
    let mut locking = Locking::new();
    let lock = locking.lock();
    lock.unlock_and_destroy();
    locking
        .world
        .assert_refused("ext_session_lock_v1", INVALID_UNLOCK);
    assert!(locking.world.server.session_lock.is_locked());
    assert_eq!(locking.world.server.unlocks, 0);
}

#[test]
fn a_destroy_after_locked_is_a_protocol_error_and_the_session_stays_locked() {
    let mut locking = Locking::new();
    let lock = locking.locked();
    lock.destroy();
    locking
        .world
        .assert_refused("ext_session_lock_v1", INVALID_DESTROY);
    assert!(locking.world.server.session_lock.is_locked());
    assert_eq!(locking.world.server.unlocks, 0);
    // The client ended, its lock with it: abandoned, still locked.
    assert_eq!(locking.world.server.abandonments, 1);
}

#[test]
fn a_lock_destroyed_before_locked_is_abandoned_and_a_new_lock_takes_over() {
    let mut locking = Locking::new();
    let lock = locking.lock();
    lock.destroy();
    locking.world.assert_served();
    assert_eq!(locking.world.server.abandonments, 1);
    assert!(locking.world.server.session_lock.is_locked());
    assert_eq!(locking.world.server.session_lock.holder(), None);
    // The compositor is asked again, and the new lock may unlock.
    let again = locking.locked();
    assert_eq!(locking.world.server.lockers.len(), 2);
    again.unlock_and_destroy();
    locking.world.assert_served();
    assert!(!locking.world.server.session_lock.is_locked());
}

#[test]
fn a_lock_client_that_ends_leaves_the_session_locked() {
    let mut locking = Locking::new();
    let _lock = locking.locked();
    end_client(&mut locking.world);
    assert_eq!(locking.world.server.abandonments, 1);
    assert_eq!(locking.world.server.unlocks, 0);
    assert!(locking.world.server.session_lock.is_locked());
    assert_eq!(locking.world.server.session_lock.lock_surfaces(), []);
}

#[test]
fn a_lock_whose_client_ended_before_it_was_answered_is_not_accepted() {
    let mut locking = Locking::new();
    locking.world.server.accept_locks = false;
    let _lock = locking.lock();
    let locker = locking.world.server.lockers[0].clone();
    end_client(&mut locking.world);
    assert!(!locker.accept());
    assert!(!locking.world.server.session_lock.is_locked());
    assert_eq!(locking.world.server.abandonments, 0);
}

#[test]
fn a_lock_surface_is_configured_at_once_with_its_output_s_size() {
    let mut locking = Locking::new();
    let lock = locking.lock();
    let (surface, _lock_surface, serial, size) = locking.lock_surface(&lock);
    assert_eq!(size, (1920, 1080));
    let held = locking.world.server.lock_surfaces[0].clone();
    let on_server: ServerSurface = locking.world.on_server(&surface);
    assert_eq!(held.wl_surface(), &on_server);
    assert_eq!(held.output(), locking.world.server.output);
    assert!(held.is_alive());
    assert!(!held.is_mapped());
    assert_eq!(held.acknowledged(), None);
    // The lock that holds the session shows it.
    assert_eq!(locking.world.server.session_lock.lock_surfaces(), [held]);
    assert!(serial > 0);
}

#[test]
fn a_lock_surface_on_a_scaled_output_is_configured_with_its_logical_size() {
    // Requirement (M22.9, D-40): a lock surface covers its output at the
    // output's scale. Technique: one scale whose logical size is not the
    // mode's. Oracle: ext-session-lock-v1 configures "the size of the
    // output" in surface-local coordinates -- 1920x1080 at 1.25 is
    // 1536x864.
    let mut locking = Locking::new();
    let output = &locking.world.server.output;
    output.change(State {
        scale: Scale::from_120ths(150).expect("a scale"),
        ..output.state()
    });
    locking.world.pump();
    let lock = locking.lock();
    let (_surface, _lock_surface, _serial, size) = locking.lock_surface(&lock);
    assert_eq!(size, (1536, 864));
}

#[test]
fn a_lock_surface_shows_only_a_buffer_of_the_size_it_acknowledged() {
    let mut locking = Locking::new();
    let lock = locking.lock();
    let (surface, lock_surface, serial, _) = locking.lock_surface(&lock);
    lock_surface.ack_configure(serial);
    locking.show(&surface, SCREEN.0, SCREEN.1);
    locking.world.assert_served();
    let held = locking.world.server.lock_surfaces[0].clone();
    assert!(held.is_mapped());
    assert_eq!(held.acknowledged(), Some(Size::new(SCREEN.0, SCREEN.1)));
    // A commit without a new buffer keeps the one it shows.
    surface.commit();
    locking.world.assert_served();
    // A buffer twice as large at a scale of two is the same size.
    surface.set_buffer_scale(2);
    locking.show(&surface, SCREEN.0 * 2, SCREEN.1 * 2);
    locking.world.assert_served();
    // A new size, acknowledged, is what the next buffer must have.
    let serial = held
        .send_configure(Size::new(800, 600))
        .expect("a configure");
    locking.world.pump();
    lock_surface.ack_configure(serial.into());
    surface.set_buffer_scale(1);
    locking.show(&surface, 800, 600);
    locking.world.assert_served();
}

#[test]
fn a_lock_surface_of_a_dmabuf_is_measured_as_one_of_shared_memory_is() {
    // A lock screen drawing on a GPU hands its frames over as DMA-BUFs:
    // the size it is held to is the buffer's, of either kind, not "no
    // buffer". Equivalence classes: a DMA-BUF of the acknowledged size is
    // shown; one of another size is refused as a buffer of shared memory
    // of that size is.
    let mut locking = Locking::new();
    let lock = locking.lock();
    let (surface, lock_surface, serial, _) = locking.lock_surface(&lock);
    lock_surface.ack_configure(serial);
    let held = locking.world.server.lock_surfaces[0].clone();
    let serial = held.send_configure(Size::new(32, 32)).expect("a configure");
    locking.world.pump();
    lock_surface.ack_configure(serial.into());
    let buffer = locking.world.dmabuf_buffer(32, 32);
    surface.attach(Some(&buffer), 0, 0);
    surface.commit();
    locking.world.assert_served();
    assert!(held.is_mapped());
    let smaller = locking.world.dmabuf_buffer(16, 16);
    surface.attach(Some(&smaller), 0, 0);
    surface.commit();
    let message = locking
        .world
        .assert_refused("ext_session_lock_surface_v1", DIMENSIONS_MISMATCH);
    assert!(message.contains("16x16"), "{message}");
}

#[test]
fn a_lock_surface_committed_before_its_first_acknowledgement_is_refused() {
    let mut locking = Locking::new();
    let lock = locking.lock();
    let (surface, _lock_surface, _, _) = locking.lock_surface(&lock);
    surface.commit();
    locking
        .world
        .assert_refused("ext_session_lock_surface_v1", COMMIT_BEFORE_FIRST_ACK);
}

#[test]
fn a_lock_surface_committed_without_a_buffer_is_refused() {
    let mut locking = Locking::new();
    let lock = locking.lock();
    let (surface, lock_surface, serial, _) = locking.lock_surface(&lock);
    lock_surface.ack_configure(serial);
    surface.commit();
    locking
        .world
        .assert_refused("ext_session_lock_surface_v1", NULL_BUFFER);
}

#[test]
fn a_lock_surface_whose_buffer_is_removed_is_refused() {
    let mut locking = Locking::new();
    let lock = locking.lock();
    let (surface, lock_surface, serial, _) = locking.lock_surface(&lock);
    lock_surface.ack_configure(serial);
    locking.show(&surface, SCREEN.0, SCREEN.1);
    surface.attach(None, 0, 0);
    surface.commit();
    locking
        .world
        .assert_refused("ext_session_lock_surface_v1", NULL_BUFFER);
}

#[test]
fn a_lock_surface_of_another_size_is_refused() {
    let mut locking = Locking::new();
    let lock = locking.lock();
    let (surface, lock_surface, serial, _) = locking.lock_surface(&lock);
    lock_surface.ack_configure(serial);
    locking.show(&surface, 640, 480);
    let message = locking
        .world
        .assert_refused("ext_session_lock_surface_v1", DIMENSIONS_MISMATCH);
    assert!(message.contains("640x480"), "{message}");
}

#[test]
fn an_acknowledgement_of_a_serial_never_sent_or_already_taken_is_refused() {
    let mut locking = Locking::new();
    let lock = locking.lock();
    let (_surface, lock_surface, serial, _) = locking.lock_surface(&lock);
    lock_surface.ack_configure(serial);
    locking.world.assert_served();
    lock_surface.ack_configure(serial);
    locking
        .world
        .assert_refused("ext_session_lock_surface_v1", INVALID_SERIAL);
}

#[test]
fn configures_past_the_bound_forget_the_oldest() {
    let mut locking = Locking::new();
    let lock = locking.lock();
    let (_surface, lock_surface, first, _) = locking.lock_surface(&lock);
    let held = locking.world.server.lock_surfaces[0].clone();
    for _ in 0..quota::PENDING_CONFIGURES {
        let _ = held.send_configure(Size::new(SCREEN.0, SCREEN.1));
    }
    locking.world.pump();
    lock_surface.ack_configure(first);
    locking
        .world
        .assert_refused("ext_session_lock_surface_v1", INVALID_SERIAL);
}

#[test]
fn a_surface_with_a_role_or_a_buffer_or_a_second_for_an_output_is_refused() {
    let mut locking = Locking::new();
    let lock = locking.lock();
    let window = locking.world.window();
    let _ = lock.get_lock_surface(&window.surface, &locking.output, &locking.world.queue(), ());
    locking.world.assert_refused("ext_session_lock_v1", ROLE);

    let mut locking = Locking::new();
    let lock = locking.lock();
    let surface = locking.world.surface();
    let buffer = locking.world.buffer(4, 4);
    surface.attach(Some(&buffer), 0, 0);
    let _ = lock.get_lock_surface(&surface, &locking.output, &locking.world.queue(), ());
    locking
        .world
        .assert_refused("ext_session_lock_v1", ALREADY_CONSTRUCTED);

    let mut locking = Locking::new();
    let lock = locking.lock();
    let _first = locking.lock_surface(&lock);
    let surface = locking.world.surface();
    let _ = lock.get_lock_surface(&surface, &locking.output, &locking.world.queue(), ());
    locking
        .world
        .assert_refused("ext_session_lock_v1", DUPLICATE_OUTPUT);
}

#[test]
fn a_lock_surface_destroyed_is_no_longer_shown_nor_configured() {
    let mut locking = Locking::new();
    let lock = locking.lock();
    let (surface, lock_surface, serial, _) = locking.lock_surface(&lock);
    lock_surface.ack_configure(serial);
    locking.show(&surface, SCREEN.0, SCREEN.1);
    let held = locking.world.server.lock_surfaces[0].clone();
    lock_surface.destroy();
    locking.world.assert_served();
    assert!(!held.is_mapped());
    assert!(!held.is_alive());
    assert_eq!(held.send_configure(Size::new(1, 1)), None);
    assert_eq!(locking.world.server.session_lock.lock_surfaces(), []);
    // Its surface's commits are nobody's concern any more.
    surface.attach(None, 0, 0);
    surface.commit();
    locking.world.assert_served();
    // The output is free for a new one.
    let _again = locking.lock_surface(&lock);
    locking.world.assert_served();
}

#[test]
fn a_compositor_that_keeps_the_defaults_is_told_only_of_locks_and_unlocks() {
    // Quiet keeps the defaults of lock_surface_created and lock_abandoned:
    // a lock surface is still configured, an abandoned lock still holds
    // the session locked.
    let mut world = World::<Quiet>::served_as(Access::Shell(ShellRole::Lock));
    let manager = world.bind::<ExtSessionLockManagerV1>(1);
    let output = world.bind::<WlOutput>(1);
    let lock = manager.lock(&world.queue(), ());
    world.pump();
    let surface = world.surface();
    let lock_surface = lock.get_lock_surface(&surface, &output, &world.queue(), ());
    let events = world.heard();
    assert_eq!(lock_configures(&events, &lock_surface).len(), 1);
    // Told locked at once, the lock may only unlock; its client's end
    // abandons it.
    end_client(&mut world);
    assert!(world.server.session_lock.is_locked());
    assert!(world.server.session_lock_state().holder().is_none());
}

#[test]
fn the_global_is_the_session_lock_manager() {
    let locking = Locking::new();
    let info = locking
        .world
        .handle()
        .backend_handle()
        .global_info(locking.world.server.session_lock.global())
        .expect("the global");
    assert_eq!(info.interface.name, "ext_session_lock_manager_v1");
    assert_eq!(info.version, 1);
}

#[test]
fn a_lock_surface_is_measured_by_its_viewport_where_it_has_one() {
    use atomos_wayland_protocols::viewporter::client::wp_viewporter::WpViewporter;

    let mut locking = Locking::new();
    let viewporter = locking.world.bind::<WpViewporter>(1);
    let lock = locking.lock();
    let (surface, lock_surface, serial, _) = locking.lock_surface(&lock);
    lock_surface.ack_configure(serial);
    // A buffer of one pixel stretched over the whole screen: the size the
    // surface takes is the viewport's.
    let viewport = viewporter.get_viewport(&surface, &locking.world.queue(), ());
    viewport.set_destination(SCREEN.0, SCREEN.1);
    locking.show(&surface, 1, 1);
    locking.world.assert_served();
    assert!(locking.world.server.lock_surfaces[0].is_mapped());
    // Without the viewport, the same buffer is a pixel: refused.
    viewport.destroy();
    surface.commit();
    locking
        .world
        .assert_refused("ext_session_lock_surface_v1", DIMENSIONS_MISMATCH);
}
