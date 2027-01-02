// SPDX-License-Identifier: Apache-2.0

//! The pacing of content updates over the wire: fifo-v1's barrier and
//! commit-timing-v1's target time holding an update in its surface's
//! queue, the order updates keep, what a synchronised subsurface's commits
//! do in it, the bound per surface, a destroyed surface's waiting updates,
//! each protocol's errors, and tearing-control-v1's hint as
//! double-buffered state.

mod common;

use std::time::Duration;

use atomos_wayland::compositor::{self, BufferAssignment, Waiting};
use atomos_wayland::quota;
use atomos_wayland_protocols::commit_timing::client::wp_commit_timer_v1::{self, WpCommitTimerV1};
use atomos_wayland_protocols::commit_timing::client::wp_commit_timing_manager_v1::{
    self, WpCommitTimingManagerV1,
};
use atomos_wayland_protocols::fifo::client::wp_fifo_manager_v1::{self, WpFifoManagerV1};
use atomos_wayland_protocols::fifo::client::wp_fifo_v1::{self, WpFifoV1};
use atomos_wayland_protocols::presentation_time::client::wp_presentation::WpPresentation;
use atomos_wayland_protocols::presentation_time::client::wp_presentation_feedback;
use atomos_wayland_protocols::tearing_control::client::wp_tearing_control_manager_v1::{
    self, WpTearingControlManagerV1,
};
use atomos_wayland_protocols::tearing_control::client::wp_tearing_control_v1::{
    self, WpTearingControlV1,
};
use atomos_wayland_protocols::tearing_control::server::wp_tearing_control_v1::PresentationHint;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface as ServerSurface;
use wayland_client::Proxy;
use wayland_client::backend::protocol::Argument;
use wayland_client::protocol::wl_buffer::WlBuffer;
use wayland_client::protocol::wl_surface::WlSurface;

use common::World;
use common::client::Event;
use common::server::{Quiet, Seen};

/// The tests' clock: the server's, one second after its start.
const NOW: Duration = Duration::from_secs(1);

/// A refresh at 60 Hz.
const REFRESH: Duration = Duration::from_nanos(16_666_667);

/// A world with fifo-v1 and commit-timing-v1 bound.
fn paced() -> (World, WpFifoManagerV1, WpCommitTimingManagerV1) {
    let mut world = World::new();
    let fifo = world.bind::<WpFifoManagerV1>(1);
    let timing = world.bind::<WpCommitTimingManagerV1>(1);
    (world, fifo, timing)
}

/// How often `surface`'s state was applied.
fn times_applied(world: &World, surface: &WlSurface) -> usize {
    let surface = world.on_server::<ServerSurface>(surface);
    world
        .server
        .committed
        .iter()
        .filter(|committed| **committed == surface)
        .count()
}

/// What of `surface`'s updates waits.
fn waiting(world: &World, surface: &WlSurface) -> Waiting {
    compositor::waiting(&world.on_server::<ServerSurface>(surface))
}

/// `surface`'s updates released for a frame presented at `reference`, as a
/// frame of the compositor releases them before it draws.
fn release_at(world: &mut World, surface: &WlSurface, reference: Duration) -> Waiting {
    let surface = world.on_server::<ServerSurface>(surface);
    let waiting = compositor::release(&surface, reference, &mut world.server);
    world.pump();
    waiting
}

/// A frame latched `surface`: its barrier cleared, and what waited for it
/// released.
fn latch(world: &mut World, surface: &WlSurface) -> Waiting {
    let _stood = compositor::clear_barrier(&world.on_server::<ServerSurface>(surface));
    release_at(world, surface, NOW)
}

/// The protocol id of the buffer `surface`'s current state shows.
fn shown_buffer(world: &World, surface: &WlSurface) -> Option<u32> {
    compositor::with_state(
        &world.on_server::<ServerSurface>(surface),
        |state| match &state.buffer {
            Some(BufferAssignment::New(held)) => {
                Some(atomos_wayland_server::Resource::id(held.buffer()).protocol_id())
            }
            _ => None,
        },
    )
    .flatten()
}

/// `buffer` attached to `surface` and committed.
fn commit_with(surface: &WlSurface, buffer: &WlBuffer) {
    surface.attach(Some(buffer), 0, 0);
    surface.commit();
}

/// `time`'s seconds' two halves and its nanoseconds, as `set_timestamp`
/// takes them.
fn halves(time: Duration) -> (u32, u32, u32) {
    let seconds = time.as_secs();
    (
        u32::try_from(seconds >> 32).expect("the high half"),
        u32::try_from(seconds & u64::from(u32::MAX)).expect("the low half"),
        time.subsec_nanos(),
    )
}

/// `time` set as the next commit's target on `timer`.
fn time_next(timer: &WpCommitTimerV1, time: Duration) {
    let (high, low, nanoseconds) = halves(time);
    timer.set_timestamp(high, low, nanoseconds);
}

/// Verifies: R22.62. Technique: state-transition. Oracle: specification.
///
/// An update with `wait_barrier` waits while the barrier an earlier update
/// set stands; the barrier stands until the compositor clears it; updates
/// apply in the order they were committed.
#[test]
fn an_update_that_waits_for_the_barrier_applies_after_the_frame_that_latched_the_one_that_set_it() {
    let (mut world, manager, _) = paced();
    let surface = world.surface();
    let fifo: WpFifoV1 = manager.get_fifo(&surface, &world.queue(), ());
    // The first sets the barrier, and waits for none: there was none.
    fifo.set_barrier();
    fifo.wait_barrier();
    let first = world.buffer(4, 4);
    commit_with(&surface, &first);
    world.pump();
    assert_eq!(times_applied(&world, &surface), 1);
    assert_eq!(
        waiting(&world, &surface),
        Waiting {
            updates: 0,
            target: None,
            barrier: true
        }
    );
    assert_eq!(
        world.server.paced,
        [world.on_server::<ServerSurface>(&surface)]
    );
    // The second and the third wait, in order.
    fifo.wait_barrier();
    fifo.set_barrier();
    let second = world.buffer(4, 4);
    commit_with(&surface, &second);
    fifo.wait_barrier();
    let third = world.buffer(4, 4);
    commit_with(&surface, &third);
    world.pump();
    assert_eq!(times_applied(&world, &surface), 1);
    assert_eq!(waiting(&world, &surface).updates, 2);
    assert_eq!(
        shown_buffer(&world, &surface),
        Some(first.id().protocol_id())
    );
    // A release with the barrier standing applies nothing.
    assert_eq!(release_at(&mut world, &surface, NOW).updates, 2);
    // Latched: the second applies and sets the barrier again, which the
    // third waits for.
    let after = latch(&mut world, &surface);
    assert_eq!(
        (
            times_applied(&world, &surface),
            after.updates,
            after.barrier
        ),
        (2, 1, true)
    );
    assert_eq!(
        shown_buffer(&world, &surface),
        Some(second.id().protocol_id())
    );
    let after = latch(&mut world, &surface);
    assert_eq!(
        (
            times_applied(&world, &surface),
            after.updates,
            after.barrier
        ),
        (3, 0, false)
    );
    assert_eq!(
        shown_buffer(&world, &surface),
        Some(third.id().protocol_id())
    );
    // A barrier cleared where none stands says so.
    assert!(!compositor::clear_barrier(
        &world.on_server::<ServerSurface>(&surface)
    ));
    world.assert_served();
}

/// Verifies: R22.62. Technique: partition. Oracle: specification.
///
/// A surface the compositor does not show waits for no barrier, as it is
/// committed and as it is released: covered, a client is not held.
#[test]
fn a_surface_not_shown_waits_for_no_barrier() {
    let (mut world, manager, _) = paced();
    let surface = world.surface();
    let fifo: WpFifoV1 = manager.get_fifo(&surface, &world.queue(), ());
    fifo.set_barrier();
    surface.commit();
    fifo.wait_barrier();
    surface.commit();
    world.pump();
    assert_eq!(times_applied(&world, &surface), 1);
    assert_eq!(waiting(&world, &surface).updates, 1);
    // Hidden since: the release applies it, the barrier standing.
    world.server.seen = Seen::Hidden;
    let after = release_at(&mut world, &surface, NOW);
    assert_eq!((times_applied(&world, &surface), after.updates), (2, 0));
    assert!(after.barrier);
    // Hidden as it is committed: applied at once.
    fifo.set_barrier();
    fifo.wait_barrier();
    surface.commit();
    world.pump();
    assert_eq!(times_applied(&world, &surface), 3);
    world.assert_served();
}

/// Verifies: R22.62. Technique: partition. Oracle: specification.
///
/// A synchronised subsurface's wait is ignored, as fifo-v1 says: its
/// commits apply with its parent's update, its barrier standing or not;
/// its barrier is set when they do.
#[test]
fn a_synchronised_subsurface_waits_for_no_barrier_and_applies_with_its_parent() {
    let (mut world, manager, _) = paced();
    let parent = world.surface();
    let child = world.surface();
    let _subsurface = world.subsurface(&child, &parent);
    let fifo: WpFifoV1 = manager.get_fifo(&child, &world.queue(), ());
    fifo.set_barrier();
    child.commit();
    parent.commit();
    world.pump();
    assert_eq!(times_applied(&world, &child), 1);
    assert!(waiting(&world, &child).barrier);
    fifo.wait_barrier();
    child.commit();
    parent.commit();
    world.pump();
    assert_eq!(times_applied(&world, &child), 2);
    assert_eq!(waiting(&world, &child).updates, 0);
    world.assert_served();
}

/// Verifies: R22.62. Technique: boundary. Oracle: specification.
///
/// A timed update waits until a frame presented at or after its time
/// releases it, and an untimed one committed after it waits behind it; a
/// time already past applies at once.
#[test]
fn a_timed_update_applies_for_the_first_frame_at_or_after_its_time_and_later_ones_wait_behind_it() {
    let (mut world, _, manager) = paced();
    let surface = world.surface();
    let timer: WpCommitTimerV1 = manager.get_timer(&surface, &world.queue(), ());
    let target = NOW + REFRESH;
    time_next(&timer, target);
    surface.commit();
    surface.commit();
    world.pump();
    assert_eq!(times_applied(&world, &surface), 0);
    assert_eq!(
        waiting(&world, &surface),
        Waiting {
            updates: 2,
            target: Some(target),
            barrier: false
        }
    );
    assert_eq!(
        world.server.paced,
        [world.on_server::<ServerSurface>(&surface)]
    );
    // A nanosecond before: nothing.
    let before = release_at(
        &mut world,
        &surface,
        target.checked_sub(Duration::from_nanos(1)).expect("a time"),
    );
    assert_eq!((times_applied(&world, &surface), before.updates), (0, 2));
    // At it: both, in order.
    let at = release_at(&mut world, &surface, target);
    assert_eq!(
        (times_applied(&world, &surface), at.updates, at.target),
        (2, 0, None)
    );
    // A time past.
    time_next(&timer, NOW.checked_sub(REFRESH).expect("a time"));
    surface.commit();
    world.pump();
    assert_eq!(times_applied(&world, &surface), 3);
    world.assert_served();
}

/// Verifies: R22.62. Technique: state-transition. Oracle: specification.
///
/// A waiting update takes its synchronised subsurface's commits as they
/// were when it was committed: what the subsurface commits after it waits
/// for its parent's next update; the subsurface made desynchronised
/// meanwhile has its own updates wait behind what was taken; and the
/// latest time of what was taken counts.
#[test]
fn a_waiting_update_takes_its_subsurface_s_commits_as_they_were_and_holds_its_later_ones_behind_it()
{
    let (mut world, _, manager) = paced();
    let parent = world.surface();
    let child = world.surface();
    let subsurface = world.subsurface(&child, &parent);
    let parent_timer: WpCommitTimerV1 = manager.get_timer(&parent, &world.queue(), ());
    let child_timer: WpCommitTimerV1 = manager.get_timer(&child, &world.queue(), ());
    // The child's first commit, timed later than its parent's.
    let taken = world.buffer(4, 4);
    time_next(&child_timer, NOW + REFRESH * 2);
    commit_with(&child, &taken);
    time_next(&parent_timer, NOW + REFRESH);
    parent.commit();
    // Committed after: the child's second, then desynchronised, its third.
    let cached = world.buffer(4, 4);
    commit_with(&child, &cached);
    subsurface.set_desync();
    let own = world.buffer(4, 4);
    commit_with(&child, &own);
    world.pump();
    assert_eq!(
        (
            times_applied(&world, &parent),
            times_applied(&world, &child)
        ),
        (0, 0)
    );
    assert_eq!(waiting(&world, &parent).target, Some(NOW + REFRESH * 2));
    assert_eq!(waiting(&world, &child).updates, 2);
    // The parent's time alone is not enough: the child's counts.
    release_at(&mut world, &parent, NOW + REFRESH);
    assert_eq!(times_applied(&world, &parent), 0);
    release_at(&mut world, &parent, NOW + REFRESH * 2);
    // The parent, then what it took of the child, then the child's own two.
    assert_eq!(
        (
            times_applied(&world, &parent),
            times_applied(&world, &child)
        ),
        (1, 3)
    );
    let order: Vec<ServerSurface> = world.server.committed.clone();
    assert_eq!(
        order,
        [
            world.on_server::<ServerSurface>(&parent),
            world.on_server::<ServerSurface>(&child),
            world.on_server::<ServerSurface>(&child),
            world.on_server::<ServerSurface>(&child)
        ]
    );
    assert_eq!(shown_buffer(&world, &child), Some(own.id().protocol_id()));
    assert_eq!(waiting(&world, &child).updates, 0);
    world.assert_served();
}

/// Verifies: R22.62. Technique: state-transition. Oracle: specification.
///
/// What a subsurface committed of its own while desynchronised, still
/// waiting for its barrier, applies before what it then committed
/// synchronised: its parent's update that claimed that commit waits for
/// it, as wayland.xml queues a synchronised commit behind the surface's
/// earlier updates -- the newer buffer is the one left shown.
#[test]
fn a_parent_s_update_waits_for_what_its_subsurface_committed_of_its_own_before_it() {
    let (mut world, manager, _) = paced();
    let parent = world.surface();
    let child = world.surface();
    let subsurface = world.subsurface(&child, &parent);
    subsurface.set_desync();
    let fifo: WpFifoV1 = manager.get_fifo(&child, &world.queue(), ());
    // The child's first sets the barrier; its second waits for it.
    fifo.set_barrier();
    let first = world.buffer(4, 4);
    commit_with(&child, &first);
    fifo.wait_barrier();
    let second = world.buffer(4, 4);
    commit_with(&child, &second);
    // Synchronised again, its third is its parent's to apply.
    subsurface.set_sync();
    let third = world.buffer(4, 4);
    commit_with(&child, &third);
    parent.commit();
    world.pump();
    assert_eq!(shown_buffer(&world, &child), Some(first.id().protocol_id()));
    assert_eq!(waiting(&world, &child).updates, 1);
    assert_eq!(
        waiting(&world, &parent).updates,
        1,
        "behind the child's own"
    );
    // A frame latched the child: its second applies, then its parent's
    // update with the third.
    latch(&mut world, &child);
    assert_eq!(shown_buffer(&world, &child), Some(third.id().protocol_id()));
    assert_eq!(waiting(&world, &parent).updates, 0);
    assert_eq!(waiting(&world, &child).updates, 0);
    world.assert_served();
}

/// Verifies: R22.62, R22.33. Technique: boundary. Oracle: specification.
///
/// A surface holds [`quota::CONTENT_UPDATES`] waiting updates; one more
/// ends its client with `wl_display.no_memory`.
#[test]
fn a_surface_past_its_bound_of_waiting_updates_ends_its_client() {
    let (mut world, _, manager) = paced();
    let surface = world.surface();
    let timer: WpCommitTimerV1 = manager.get_timer(&surface, &world.queue(), ());
    for _ in 0..quota::CONTENT_UPDATES {
        time_next(&timer, NOW + REFRESH);
        surface.commit();
    }
    world.pump();
    assert_eq!(waiting(&world, &surface).updates, quota::CONTENT_UPDATES);
    world.assert_served();
    surface.commit();
    assert_eq!(
        world.assert_refused("wl_display", 2),
        format!(
            "at most {} content updates of one surface waiting for their constraints",
            quota::CONTENT_UPDATES
        )
    );
}

/// Verifies: R22.62. Technique: state-transition. Oracle: specification.
///
/// A surface destroyed with updates waiting: their feedback is told
/// discarded, their buffers are released, and what one took of a
/// subsurface waits in that subsurface's cache again.
#[test]
fn a_destroyed_surface_s_waiting_updates_are_discarded_and_its_subsurface_s_commits_given_back() {
    let (mut world, _, manager) = paced();
    let presentation = world.bind::<WpPresentation>(2);
    let parent = world.surface();
    let child = world.surface();
    let _subsurface = world.subsurface(&child, &parent);
    let timer: WpCommitTimerV1 = manager.get_timer(&parent, &world.queue(), ());
    let taken = world.buffer(4, 4);
    commit_with(&child, &taken);
    let buffer = world.buffer(4, 4);
    let feedback = presentation.feedback(&parent, &world.queue(), ());
    time_next(&timer, NOW + REFRESH);
    commit_with(&parent, &buffer);
    world.pump();
    assert_eq!(waiting(&world, &parent).updates, 1);
    let _ = world.heard();
    parent.destroy();
    let heard = world.heard();
    assert!(
        heard.iter().any(|event| matches!(
            event,
            Event::Feedback(id, wp_presentation_feedback::Event::Discarded) if *id == feedback.id()
        )),
        "{heard:?}"
    );
    assert!(
        heard
            .iter()
            .any(|event| matches!(event, Event::Release(id) if *id == buffer.id())),
        "{heard:?}"
    );
    // Orphaned, the child's next commit applies what was given back with
    // it, as a cache does.
    assert_eq!(shown_buffer(&world, &child), None);
    child.commit();
    world.pump();
    assert_eq!(shown_buffer(&world, &child), Some(taken.id().protocol_id()));
    world.assert_served();
}

/// Verifies: R22.62. Technique: decision-table. Oracle: specification.
///
/// fifo-v1's errors, each ending its client: a second object of a surface,
/// and a request once the surface is destroyed. An object destroyed lets
/// another be made, and leaves what it requested.
#[test]
fn fifo_refuses_a_second_object_and_a_request_on_a_destroyed_surface() {
    let (mut world, manager, _) = paced();
    let surface = world.surface();
    let fifo: WpFifoV1 = manager.get_fifo(&surface, &world.queue(), ());
    fifo.set_barrier();
    fifo.destroy();
    surface.commit();
    world.pump();
    assert!(waiting(&world, &surface).barrier);
    let again: WpFifoV1 = manager.get_fifo(&surface, &world.queue(), ());
    world.assert_served();
    let _second: WpFifoV1 = manager.get_fifo(&surface, &world.queue(), ());
    world.assert_refused(
        "wp_fifo_manager_v1",
        wp_fifo_manager_v1::Error::AlreadyExists as u32,
    );
    drop(again);

    for request in [WpFifoV1::set_barrier, WpFifoV1::wait_barrier] {
        let (mut world, manager, _) = paced();
        let surface = world.surface();
        let fifo: WpFifoV1 = manager.get_fifo(&surface, &world.queue(), ());
        surface.destroy();
        world.pump();
        request(&fifo);
        world.assert_refused("wp_fifo_v1", wp_fifo_v1::Error::SurfaceDestroyed as u32);
    }
}

/// Verifies: R22.62. Technique: decision-table. Oracle: specification.
///
/// commit-timing-v1's errors, each ending its client: a second timer of a
/// surface, a second time before a commit, nanoseconds of a second, and a
/// time once the surface is destroyed. A timer destroyed lets another be
/// made, and leaves the time it set.
#[test]
fn commit_timing_refuses_a_second_timer_a_second_time_a_whole_second_of_nanoseconds_and_a_destroyed_surface()
 {
    let (mut world, _, manager) = paced();
    let surface = world.surface();
    let timer: WpCommitTimerV1 = manager.get_timer(&surface, &world.queue(), ());
    time_next(&timer, NOW + REFRESH);
    timer.destroy();
    surface.commit();
    world.pump();
    assert_eq!(waiting(&world, &surface).target, Some(NOW + REFRESH));
    let _again: WpCommitTimerV1 = manager.get_timer(&surface, &world.queue(), ());
    world.assert_served();
    let _second: WpCommitTimerV1 = manager.get_timer(&surface, &world.queue(), ());
    world.assert_refused(
        "wp_commit_timing_manager_v1",
        wp_commit_timing_manager_v1::Error::CommitTimerExists as u32,
    );

    let (mut world, _, manager) = paced();
    let surface = world.surface();
    let timer: WpCommitTimerV1 = manager.get_timer(&surface, &world.queue(), ());
    time_next(&timer, NOW);
    time_next(&timer, NOW);
    world.assert_refused(
        "wp_commit_timer_v1",
        wp_commit_timer_v1::Error::TimestampExists as u32,
    );

    let (mut world, _, manager) = paced();
    let surface = world.surface();
    let timer: WpCommitTimerV1 = manager.get_timer(&surface, &world.queue(), ());
    timer.set_timestamp(0, 1, 1_000_000_000);
    world.assert_refused(
        "wp_commit_timer_v1",
        wp_commit_timer_v1::Error::InvalidTimestamp as u32,
    );

    let (mut world, _, manager) = paced();
    let surface = world.surface();
    let timer: WpCommitTimerV1 = manager.get_timer(&surface, &world.queue(), ());
    surface.destroy();
    world.pump();
    time_next(&timer, NOW);
    world.assert_refused(
        "wp_commit_timer_v1",
        wp_commit_timer_v1::Error::SurfaceDestroyed as u32,
    );
}

/// The hint `surface`'s current state holds.
fn current_hint(world: &World, surface: &WlSurface) -> PresentationHint {
    compositor::with_state(&world.on_server::<ServerSurface>(surface), |state| {
        state.presentation_hint
    })
    .expect("a surface of the crate's")
}

/// Verifies: R22.62. Technique: state-transition. Oracle: specification.
///
/// The hint is double-buffered and stays until changed; its object
/// destroyed sets it back to `vsync` at the next commit and lets another
/// be made; a value of no entry changes nothing; once the surface is gone
/// the object is inert; a second object is `tearing_control_exists`.
#[test]
fn the_presentation_hint_is_double_buffered_and_goes_back_to_vsync_with_its_object() {
    let mut world = World::new();
    let manager = world.bind::<WpTearingControlManagerV1>(1);
    let surface = world.surface();
    assert_eq!(current_hint(&world, &surface), PresentationHint::Vsync);
    let tearing: WpTearingControlV1 = manager.get_tearing_control(&surface, &world.queue(), ());
    tearing.set_presentation_hint(wp_tearing_control_v1::PresentationHint::Async);
    world.pump();
    assert_eq!(current_hint(&world, &surface), PresentationHint::Vsync);
    surface.commit();
    world.pump();
    assert_eq!(current_hint(&world, &surface), PresentationHint::Async);
    // It stays, commit after commit.
    surface.commit();
    // A value of no entry: nothing changes.
    world.send_raw(&tearing, 0, vec![Argument::Uint(7)]);
    surface.commit();
    world.pump();
    assert_eq!(current_hint(&world, &surface), PresentationHint::Async);
    tearing.destroy();
    world.pump();
    assert_eq!(current_hint(&world, &surface), PresentationHint::Async);
    surface.commit();
    world.pump();
    assert_eq!(current_hint(&world, &surface), PresentationHint::Vsync);
    let again: WpTearingControlV1 = manager.get_tearing_control(&surface, &world.queue(), ());
    surface.destroy();
    world.pump();
    again.set_presentation_hint(wp_tearing_control_v1::PresentationHint::Async);
    world.assert_served();
    let other = world.surface();
    let _first: WpTearingControlV1 = manager.get_tearing_control(&other, &world.queue(), ());
    let _second: WpTearingControlV1 = manager.get_tearing_control(&other, &world.queue(), ());
    world.assert_refused(
        "wp_tearing_control_manager_v1",
        wp_tearing_control_manager_v1::Error::TearingControlExists as u32,
    );
}

/// Verifies: R22.62. Technique: state-transition. Oracle: specification
/// -- `CompositorHandler`'s defaults: a compositor that paces nothing has
/// every time come and no surface shown, so that an update that waits for
/// a barrier applies as it is committed, and the barrier it set stands.
#[test]
fn a_compositor_that_paces_nothing_applies_every_update_as_it_is_committed() {
    let mut world = World::<Quiet>::served();
    let manager = world.bind::<WpFifoManagerV1>(1);
    let surface = world.surface();
    let fifo: WpFifoV1 = manager.get_fifo(&surface, &world.queue(), ());
    fifo.set_barrier();
    surface.commit();
    fifo.wait_barrier();
    fifo.set_barrier();
    surface.commit();
    world.pump();
    assert_eq!(world.server.committed, 2);
    assert_eq!(
        compositor::waiting(&world.on_server::<ServerSurface>(&surface)),
        Waiting {
            updates: 0,
            target: None,
            barrier: true
        }
    );
    world.assert_served();
}

/// Verifies: R22.62. Technique: state-transition. Oracle: specification
/// -- each manager's destroy: "objects created through this interface
/// remain unaffected", so a fifo object, a timer and a tearing control
/// made before their managers went keep working.
#[test]
fn the_objects_a_destroyed_manager_made_keep_working() {
    let (mut world, fifo_manager, timing_manager) = paced();
    let tearing_manager = world.bind::<WpTearingControlManagerV1>(1);
    let surface = world.surface();
    let fifo: WpFifoV1 = fifo_manager.get_fifo(&surface, &world.queue(), ());
    let timer: WpCommitTimerV1 = timing_manager.get_timer(&surface, &world.queue(), ());
    let tearing: WpTearingControlV1 =
        tearing_manager.get_tearing_control(&surface, &world.queue(), ());
    fifo_manager.destroy();
    timing_manager.destroy();
    tearing_manager.destroy();
    fifo.set_barrier();
    tearing.set_presentation_hint(wp_tearing_control_v1::PresentationHint::Async);
    surface.commit();
    fifo.wait_barrier();
    time_next(&timer, NOW + REFRESH);
    surface.commit();
    world.pump();
    assert_eq!(times_applied(&world, &surface), 1);
    assert_eq!(current_hint(&world, &surface), PresentationHint::Async);
    assert_eq!(
        waiting(&world, &surface),
        Waiting {
            updates: 1,
            target: Some(NOW + REFRESH),
            barrier: true
        }
    );
    world.assert_served();
}

/// Verifies: R22.62. Technique: decision-table. Oracle: specification.
///
/// What a parent's waiting update took of its subsurfaces, as it applies:
/// a subsurface destroyed since has its commit discarded, its buffer
/// released; one whose `wl_subsurface` was destroyed since is no longer
/// the parent's, and its commit waits in its own cache again, which its
/// next commit applies.
#[test]
fn a_parent_s_update_lets_go_of_what_it_took_of_a_subsurface_gone_or_orphaned_since() {
    let (mut world, _, manager) = paced();
    let parent = world.surface();
    let gone = world.surface();
    let orphan = world.surface();
    let gone_role = world.subsurface(&gone, &parent);
    let orphan_role = world.subsurface(&orphan, &parent);
    let timer: WpCommitTimerV1 = manager.get_timer(&parent, &world.queue(), ());
    let lost = world.buffer(4, 4);
    commit_with(&gone, &lost);
    let kept = world.buffer(4, 4);
    commit_with(&orphan, &kept);
    time_next(&timer, NOW + REFRESH);
    parent.commit();
    world.pump();
    assert_eq!(waiting(&world, &parent).updates, 1);
    gone_role.destroy();
    gone.destroy();
    orphan_role.destroy();
    world.pump();
    let _ = world.heard();
    release_at(&mut world, &parent, NOW + REFRESH);
    assert_eq!(times_applied(&world, &parent), 1);
    let heard = world.heard();
    assert!(
        heard
            .iter()
            .any(|event| matches!(event, Event::Release(id) if *id == lost.id())),
        "{heard:?}"
    );
    assert_eq!(shown_buffer(&world, &orphan), None);
    orphan.commit();
    world.pump();
    assert_eq!(shown_buffer(&world, &orphan), Some(kept.id().protocol_id()));
    world.assert_served();
}

/// Verifies: R22.62. Technique: decision-table. Oracle: specification.
///
/// A parent destroyed with an update waiting lets go of what it took of
/// each subsurface as that subsurface now is: one destroyed since has its
/// commit discarded; one that committed again since has the commit taken
/// back beneath that later one; one whose own update waited behind the
/// parent's has that update released, where it waits for its own time and
/// the compositor is told it is paced.
#[test]
fn a_destroyed_parent_lets_go_of_what_it_took_of_each_subsurface_as_each_now_is() {
    let (mut world, _, manager) = paced();
    let parent = world.surface();
    let gone = world.surface();
    let cached = world.surface();
    let own = world.surface();
    let gone_role = world.subsurface(&gone, &parent);
    let _cached_role = world.subsurface(&cached, &parent);
    let own_role = world.subsurface(&own, &parent);
    let parent_timer: WpCommitTimerV1 = manager.get_timer(&parent, &world.queue(), ());
    let own_timer: WpCommitTimerV1 = manager.get_timer(&own, &world.queue(), ());
    let lost = world.buffer(4, 4);
    commit_with(&gone, &lost);
    let taken = world.buffer(4, 4);
    commit_with(&cached, &taken);
    let first = world.buffer(4, 4);
    commit_with(&own, &first);
    time_next(&parent_timer, NOW + REFRESH);
    parent.commit();
    // Committed after the parent's update: the one child's next, into its
    // cache; the other's own, desynchronised and timed later still.
    let later = world.buffer(4, 4);
    commit_with(&cached, &later);
    own_role.set_desync();
    time_next(&own_timer, NOW + REFRESH * 4);
    own.commit();
    gone_role.destroy();
    gone.destroy();
    world.pump();
    assert_eq!(waiting(&world, &parent).updates, 1);
    assert_eq!(waiting(&world, &own).updates, 1);
    let _ = world.heard();
    world.server.paced.clear();
    parent.destroy();
    world.pump();
    let heard = world.heard();
    assert!(
        heard
            .iter()
            .any(|event| matches!(event, Event::Release(id) if *id == lost.id())),
        "{heard:?}"
    );
    assert_eq!(waiting(&world, &own).updates, 1);
    assert_eq!(world.server.paced, [world.on_server::<ServerSurface>(&own)]);
    // Orphaned, the child's next commit applies what was taken back,
    // beneath the later commit, which is the one shown.
    cached.commit();
    world.pump();
    assert_eq!(
        shown_buffer(&world, &cached),
        Some(later.id().protocol_id())
    );
    world.assert_served();
}
