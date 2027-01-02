// SPDX-License-Identifier: Apache-2.0

//! The values a client sizes that the two protocols which came after the
//! bound keep -- a window's tag (xdg-toplevel-tag) and its name in a
//! session, with the session's id (xdg-session-management) -- counted over
//! the wire against the one bound, `quota::RETAINED_BYTES` (rules R22.33),
//! as `tests/retained.rs` counts the others: a client the bytes take exactly
//! to the bound is served, one byte more ends it alone with
//! `wl_display.no_memory` and a neighbour goes on; a value in place of
//! another counts as itself alone; and what a window kept is given back as
//! the window goes. The updates a surface's queue holds waiting for their
//! constraints count with the surface's other copies of its damage, and a
//! subsurface's cached commit an update claims counts once, as the
//! claiming surface's, and again as the subsurface's as it is given back.
//!
//! The client is taken near the bound by a charge the test holds on its
//! behalf beside what the client keeps already, so that each value meets
//! the bound at its own exact byte: no test floods the whole bound with
//! one kind of value over the wire, the rest of the bound charged
//! beforehand in each, the one charge the values would be counted in.

mod common;

use std::time::Duration;

use atomos_wayland::compositor::{self, Operation};
use atomos_wayland::geometry::{Logical, Rectangle};
use atomos_wayland::quota;
use atomos_wayland::retained::{Charge, EXHAUSTED};
use atomos_wayland::session_management::SESSION_MANAGEMENT_VERSION;
use atomos_wayland::toplevel_tag::TOPLEVEL_TAG_VERSION;
use atomos_wayland_protocols::commit_timing::client::wp_commit_timer_v1::WpCommitTimerV1;
use atomos_wayland_protocols::commit_timing::client::wp_commit_timing_manager_v1::WpCommitTimingManagerV1;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface as ServerSurface;
use atomos_wayland_protocols::xdg_session_management::client::xdg_session_manager_v1::{
    Reason, XdgSessionManagerV1,
};
use atomos_wayland_protocols::xdg_toplevel_tag::client::xdg_toplevel_tag_manager_v1::XdgToplevelTagManagerV1;

use common::{World, wire};

/// `wl_display.error.no_memory`.
const NO_MEMORY: u32 = 2;

/// The bytes the string that holds a tag, a session's id or a name is
/// charged beside its text.
const STRING: usize = size_of::<String>();

/// `world`'s client charged all of its bound but `room` bytes beside what
/// it keeps already, as if other stores of its held them; the charge is
/// the test's, kept while it lives.
fn charged_all_but(world: &World, room: usize) -> Charge {
    world
        .server
        .retained
        .charge(
            &world.client.id(),
            quota::RETAINED_BYTES - world.server.retained.held(&world.client.id()) - room,
        )
        .expect("a client short of its bound is charged up to it")
}

/// Verifies: R22.33. Technique: boundary. Oracle: specification.
/// Escape: ESC-131.
///
/// The tags of a client's windows fill what the test left of its bound,
/// the rest of it charged beforehand, to their byte, a tag in the place of
/// another counting as itself alone; one byte more ends it. The tags alone
/// are not made to fill the whole bound: the charge is the one either way.
#[test]
fn a_window_s_tags_fill_the_bound_to_their_byte_and_one_more_ends_its_client() {
    let mut world = World::new();
    let mut neighbour = world.neighbour();
    let tags: XdgToplevelTagManagerV1 = world.bind(TOPLEVEL_TAG_VERSION);
    let first = world.configured_window();
    let second = world.configured_window();
    let _others = charged_all_but(&world, 2 * STRING + "main".len() + "a".len());
    tags.set_toplevel_tag(&first.toplevel, wire("main"));
    tags.set_toplevel_tag(&second.toplevel, wire("a"));
    world.assert_served();
    // A tag in its place counts as itself alone.
    tags.set_toplevel_tag(&first.toplevel, wire("menu"));
    world.assert_served();
    assert_eq!(
        world.server.retained.held(&world.client.id()),
        quota::RETAINED_BYTES
    );
    tags.set_toplevel_tag(&second.toplevel, wire("ab"));
    assert_eq!(world.assert_refused("wl_display", NO_MEMORY), EXHAUSTED);
    world.assert_neighbour_served(&mut neighbour);
}

/// Verifies: R22.33. Technique: boundary. Oracle: specification.
/// Escape: ESC-131.
///
/// A window's name in a session counts with its session's id, filling
/// what the test left of the client's bound, the rest of it charged
/// beforehand; a name in the place of another, by `rename`, counts as
/// itself alone; one byte more ends the client.
#[test]
fn a_window_s_name_in_a_session_fills_the_bound_to_its_byte_and_one_more_ends_its_client() {
    let mut world = World::new();
    let mut neighbour = world.neighbour();
    let manager: XdgSessionManagerV1 = world.bind(SESSION_MANAGEMENT_VERSION);
    // The compositor's first id, "first", kept for the session object.
    let session = manager.get_session(Reason::Launch, None, &world.queue(), ());
    let window = world.configured_window();
    world.assert_served();
    let _others = charged_all_but(&world, STRING + "first".len() + STRING + "main".len());
    let named = session.add_toplevel(&window.toplevel, wire("main"), &world.queue(), ());
    world.assert_served();
    named.rename(wire("mail"));
    world.assert_served();
    assert_eq!(
        world
            .server
            .toplevels
            .last()
            .and_then(|toplevel| toplevel.session_name().map(|named| named.name)),
        Some("mail".to_owned())
    );
    named.rename(wire("mails"));
    assert_eq!(world.assert_refused("wl_display", NO_MEMORY), EXHAUSTED);
    world.assert_neighbour_served(&mut neighbour);
}

/// Verifies: R22.33. Technique: boundary. Oracle: specification.
///
/// A session object keeps its session's id while it lives, one as many as
/// its client makes objects: counted, the one that would take it past what
/// the test left of its bound, the rest of it charged beforehand, ends it.
#[test]
fn a_session_object_s_id_counts_and_one_past_the_bound_ends_its_client() {
    let mut world = World::new();
    let mut neighbour = world.neighbour();
    let manager: XdgSessionManagerV1 = world.bind(SESSION_MANAGEMENT_VERSION);
    let _first = manager.get_session(Reason::Launch, None, &world.queue(), ());
    world.assert_served();
    let _others = charged_all_but(&world, STRING + "second".len() - 1);
    let _second = manager.get_session(Reason::Launch, None, &world.queue(), ());
    assert_eq!(world.assert_refused("wl_display", NO_MEMORY), EXHAUSTED);
    world.assert_neighbour_served(&mut neighbour);
}

/// Verifies: R22.33. Technique: state transition. Oracle: specification
/// (every value's charge given back as it goes).
///
/// A window's tag and its name in a session, with its title, are given
/// back as its `xdg_toplevel` goes, though a handle of the window outlives
/// it; the session's id as the last object that holds it goes: the
/// session's and the window's `xdg_toplevel_session_v1`.
#[test]
fn what_a_window_kept_is_given_back_as_it_goes_and_a_session_s_id_with_its_object() {
    let mut world = World::new();
    let tags: XdgToplevelTagManagerV1 = world.bind(TOPLEVEL_TAG_VERSION);
    let manager: XdgSessionManagerV1 = world.bind(SESSION_MANAGEMENT_VERSION);
    let id = world.client.id();
    let window = world.configured_window();
    world.assert_served();
    let before = world.server.retained.held(&id);
    let session = manager.get_session(Reason::Launch, None, &world.queue(), ());
    world.assert_served();
    let with_session = world.server.retained.held(&id);
    assert_eq!(with_session, before + STRING + "first".len());
    tags.set_toplevel_tag(&window.toplevel, wire("main"));
    let named = session.add_toplevel(&window.toplevel, wire("editor"), &world.queue(), ());
    window.toplevel.set_title(wire("a title"));
    world.assert_served();
    assert_eq!(
        world.server.retained.held(&id),
        with_session
            + (STRING + "main".len())
            + (STRING + "first".len() + STRING + "editor".len())
            + (size_of::<atomos_wayland_protocols::WireString>() + "a title".len())
    );
    let handle = world.server.toplevels.last().expect("the window").clone();
    window.toplevel.destroy();
    world.assert_served();
    assert_eq!(world.server.retained.held(&id), with_session);
    assert_eq!((handle.tag(), handle.title()), (None, None));
    assert!(handle.session_name().is_none());
    session.destroy();
    world.assert_served();
    assert_eq!(world.server.retained.held(&id), with_session);
    named.destroy();
    world.assert_served();
    assert_eq!(world.server.retained.held(&id), before);
}

/// Verifies: R22.33. Technique: boundary. Oracle: specification.
///
/// A surface's content updates waiting for their constraints hold each its
/// copy of the surface's damage, counted with the surface's other copies:
/// the damage of updates that wait fills the bound to its byte, and one
/// rectangle more ends the client.
#[test]
fn the_damage_of_updates_that_wait_counts_and_one_rectangle_past_the_bound_ends_its_client() {
    let mut world = World::new();
    let mut neighbour = world.neighbour();
    let timing: WpCommitTimingManagerV1 = world.bind(1);
    let surface = world.surface();
    let timer: WpCommitTimerV1 = timing.get_timer(&surface, &world.queue(), ());
    world.assert_served();
    let damage = size_of::<compositor::Damage>();
    let _others = charged_all_but(&world, 3 * damage);
    // Two updates timed ten seconds ahead wait, each with its damage.
    for update in 0..2 {
        timer.set_timestamp(0, 10, 0);
        surface.damage(update, update, 1, 1);
        surface.commit();
    }
    world.assert_served();
    let on_server: ServerSurface = world.on_server(&surface);
    assert_eq!(compositor::waiting(&on_server).updates, 2);
    surface.damage(2, 2, 1, 1);
    world.assert_served();
    surface.damage(3, 3, 1, 1);
    assert_eq!(world.assert_refused("wl_display", NO_MEMORY), EXHAUSTED);
    world.assert_neighbour_served(&mut neighbour);
}

/// `world`'s client's bytes kept, as the compositor counts them.
fn kept_bytes(world: &World) -> usize {
    world.server.retained.held(&world.client.id())
}

/// Verifies: R22.33. Technique: state-transition. Oracle: specification
/// (`quota::RETAINED_BYTES`: each copy a client has kept counted once).
///
/// A synchronised subsurface's cached commit, claimed by its parent's
/// update that waits, is counted as the parent's from then on and no longer
/// as the subsurface's, so that it is counted once; given back to the
/// subsurface's cache as the parent is destroyed, it is counted there
/// again.
#[test]
fn a_cached_commit_claimed_by_a_waiting_update_counts_once_and_again_as_it_is_given_back() {
    let mut world = World::new();
    let timing: WpCommitTimingManagerV1 = world.bind(1);
    let parent = world.surface();
    let child = world.surface();
    let _subsurface = world.subsurface(&child, &parent);
    let timer: WpCommitTimerV1 = timing.get_timer(&parent, &world.queue(), ());
    world.assert_served();
    let damage = size_of::<compositor::Damage>();
    let before = kept_bytes(&world);
    child.damage(0, 0, 1, 1);
    child.commit();
    world.assert_served();
    assert_eq!(
        kept_bytes(&world),
        before + damage,
        "the cached commit's damage"
    );
    timer.set_timestamp(0, 10, 0);
    parent.commit();
    world.assert_served();
    let on_server: ServerSurface = world.on_server(&parent);
    assert_eq!(compositor::waiting(&on_server).updates, 1);
    assert_eq!(kept_bytes(&world), before + damage, "claimed, counted once");
    timer.destroy();
    parent.destroy();
    world.assert_served();
    assert_eq!(
        kept_bytes(&world),
        before + damage,
        "given back, counted again"
    );
}

/// Verifies: R22.33. Technique: state-transition. Oracle: specification
/// (`quota::RETAINED_BYTES`: each copy a client has kept counted once).
///
/// A subsurface made desynchronised makes an update of its cached commit,
/// which claims its own synchronised subsurface's cached commit: waiting,
/// both are counted as the subsurface's update, the claimed one no longer
/// as its subsurface's.
#[test]
fn a_cache_made_an_update_by_set_desync_counts_what_it_claimed_once() {
    let mut world = World::new();
    let timing: WpCommitTimingManagerV1 = world.bind(1);
    let parent = world.surface();
    let child = world.surface();
    let grandchild = world.surface();
    let subsurface = world.subsurface(&child, &parent);
    let _below = world.subsurface(&grandchild, &child);
    let timer: WpCommitTimerV1 = timing.get_timer(&child, &world.queue(), ());
    world.assert_served();
    let damage = size_of::<compositor::Damage>();
    let before = kept_bytes(&world);
    grandchild.damage(0, 0, 1, 1);
    grandchild.commit();
    timer.set_timestamp(0, 10, 0);
    child.damage(0, 0, 1, 1);
    child.commit();
    world.assert_served();
    assert_eq!(
        kept_bytes(&world),
        before + 2 * damage,
        "two cached commits"
    );
    subsurface.set_desync();
    world.assert_served();
    let on_server: ServerSurface = world.on_server(&child);
    assert_eq!(compositor::waiting(&on_server).updates, 1);
    assert_eq!(
        kept_bytes(&world),
        before + 2 * damage,
        "one update, counted once"
    );
}

/// Verifies: R22.33. Technique: state-transition. Oracle: specification
/// (`quota::RETAINED_BYTES`: each copy a client has kept counted once).
///
/// A synchronised subsurface's cached region, claimed by its parent's
/// update that waits, is counted as the subsurface's again once the
/// compositor applies the update -- outside any request of the client's
/// -- so that the parent's next request, which counts the parent alone,
/// leaves it counted.
#[test]
fn a_claimed_commit_applied_by_the_compositor_counts_as_its_subsurface_s_again() {
    let mut world = World::new();
    let timing: WpCommitTimingManagerV1 = world.bind(1);
    let parent = world.surface();
    let child = world.surface();
    let _subsurface = world.subsurface(&child, &parent);
    let timer: WpCommitTimerV1 = timing.get_timer(&parent, &world.queue(), ());
    world.assert_served();
    let rectangle = size_of::<(Operation, Rectangle<Logical>)>();
    let damage = size_of::<compositor::Damage>();
    let before = kept_bytes(&world);
    let region = world.region();
    for x in 0..3 {
        region.add(x, 0, 1, 1);
    }
    child.set_input_region(Some(&region));
    region.destroy();
    child.commit();
    // Its pending copy let go of, the cache holds the one copy.
    child.set_input_region(None);
    world.assert_served();
    assert_eq!(kept_bytes(&world), before + 3 * rectangle, "cached");
    timer.set_timestamp(0, 10, 0);
    parent.commit();
    world.assert_served();
    let on_server: ServerSurface = world.on_server(&parent);
    assert_eq!(compositor::waiting(&on_server).updates, 1);
    assert_eq!(kept_bytes(&world), before + 3 * rectangle, "claimed");
    let left = compositor::release(&on_server, Duration::MAX, &mut world.server);
    assert_eq!(left.updates, 0);
    assert_eq!(kept_bytes(&world), before + 3 * rectangle, "applied");
    // The parent's request counts the parent again, the region the child's.
    parent.damage(0, 0, 1, 1);
    world.assert_served();
    assert_eq!(
        kept_bytes(&world),
        before + 3 * rectangle + damage,
        "the parent counted again"
    );
}
