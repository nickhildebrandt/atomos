// SPDX-License-Identifier: GPL-3.0-or-later

//! A client's buffer not ready on the screen: a commit whose fence has not
//! signalled -- an eventfd standing in for a GPU's, handed in as
//! `linux-drm-syncobj-v1`'s acquire point is (`await_ready`) -- keeps its
//! window's picture and its frame callback, another window's frames go on
//! meanwhile, and the session's loop, watching the fence, shows the new
//! picture once it signals (roadmap M22.70, the readiness wait; the porting
//! record's D-28).

mod common;

use std::fs::File;
use std::io::Write as _;
use std::time::{Duration, Instant};

use atomos_compositor::headless::Headless;
use atomos_compositor::session::{Session, serve_clients, turn};
use atomos_event_loop::EventLoop;
use atomos_syscall::event::{EventfdFlags, eventfd};
use atomos_testkit::timeout::Timeout;
use atomos_wayland::compositor::await_ready;
use atomos_wayland_server::Resource as _;
use wayland_client::protocol::wl_surface::WlSurface;

use common::world::{World, id, near, surface_location};

/// A turn of the loop here waits for nothing: the fence's source is ready
/// as the turn begins, or it is not.
const AT_ONCE: Duration = Duration::ZERO;

/// The pixel at the middle of the 60 x 40 window whose surface is
/// `surface`.
fn middle(world: &mut World, surface: &WlSurface) -> [u8; 4] {
    let (x, y) = surface_location(world, surface).expect("the window placed");
    let at = |place: i32, half: i32| u32::try_from(place + half).expect("on the screen");
    world.pixel(at(x, 30), at(y, 20))
}

/// Verifies: M22.70 (the readiness wait). Technique: state-transition,
/// with a breaker: without the wait the late window's new picture shows
/// at once, and the first look fails. Oracle: the screen's pixels and the
/// frame callbacks answered.
#[test]
fn a_window_whose_buffer_is_not_ready_keeps_its_picture_and_holds_no_other_window() {
    let mut world = World::new(60_000);
    let other = world.shown(60, 40, 0xff00_00ff);
    let late = world.shown(60, 40, 0xff00_ff00);
    let served = world
        .session
        .desktop()
        .windows()
        .iter()
        .find(|held| held.toplevel.wl_surface().id().protocol_id() == id(&late.surface))
        .map(|held| held.toplevel.wl_surface().clone())
        .expect("the late window served");
    let fence = eventfd(0, EventfdFlags::NONBLOCK).expect("an eventfd");
    let mut end = File::from(fence.try_clone().expect("its copy"));
    await_ready(&served, fence);
    // Its next picture, red, waits for the fence, its frame callback with
    // it.
    let red = world.buffer(60, 40, 0xffff_0000);
    late.surface.attach(Some(&red), 0, 0);
    late.surface.damage_buffer(0, 0, 60, 40);
    let done = world.told.done.len();
    let _frame = late.surface.frame(&world.handle(), ());
    late.surface.commit();
    // The other window's frames go on meanwhile.
    world.show(&other.surface, 60, 40, 0xffff_ff00);
    assert_eq!(world.told.done.len(), done + 1, "the other window's alone");
    assert!(
        near(middle(&mut world, &late.surface), [0, 255, 0, 255]),
        "the late window keeps its picture"
    );
    assert_eq!(world.session.desktop().paced_surfaces(), 1);
    // The session's loop watches the fence; signalled, the picture waits
    // no more.
    let mut event_loop = EventLoop::<Session<Headless>>::new().expect("a loop");
    serve_clients(&event_loop.handle(), &mut world.session).expect("the clients' sources");
    turn(&mut event_loop, &mut world.session, AT_ONCE).expect("a turn");
    assert_eq!(world.session.desktop().paced_surfaces(), 1, "still waiting");
    end.write_all(&1_u64.to_ne_bytes()).expect("signalled");
    let since = Instant::now();
    while world.session.desktop().paced_surfaces() > 0 {
        assert!(
            since.elapsed() < Timeout::Answer.duration(),
            "the signalled fence was never watched"
        );
        turn(&mut event_loop, &mut world.session, AT_ONCE).expect("a turn");
    }
    world.until(|told| told.done.len() > done + 1, "the late window's frame");
    assert!(
        near(middle(&mut world, &late.surface), [255, 0, 0, 255]),
        "the late window's new picture"
    );
}
