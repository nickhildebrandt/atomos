// SPDX-License-Identifier: Apache-2.0

//! The readiness of a content update's buffers over the wire: an update
//! that waits for a fence -- an eventfd standing in for a GPU's, handed in
//! as `linux-drm-syncobj-v1`'s acquire point is (`await_ready`) -- held in
//! its surface's queue with what it carries, later updates of the surface
//! behind it, other surfaces never held, a synchronised subsurface's
//! waiting commit holding the parent's update that claimed it, every way
//! out ending the wait, and a hidden surface held as a shown one.

mod common;

use std::fs::File;
use std::io::Write as _;
use std::os::fd::OwnedFd;
use std::time::Duration;

use atomos_syscall::event::{EventfdFlags, eventfd};
use atomos_syscall_process::Errno;
use atomos_wayland::access::Access;
use atomos_wayland::compositor::{self, BufferAssignment, Unready};
use atomos_wayland_harness::{Harness, Seen};
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface as ServerSurface;
use proptest::prelude::{prop, prop_assert_eq, proptest};
use proptest::strategy::{Strategy as _, Union};
use wayland_client::Proxy;
use wayland_client::protocol::wl_buffer::WlBuffer;
use wayland_client::protocol::wl_surface::WlSurface;

use common::World;
use common::client::Event;

/// A fence that has not signalled: an eventfd at nought, and the end the
/// test signals it by.
fn fence() -> (OwnedFd, File) {
    let fence = eventfd(0, EventfdFlags::NONBLOCK).expect("an eventfd");
    let end = File::from(fence.try_clone().expect("its copy"));
    (fence, end)
}

/// `end`'s fence signalled.
fn signal(mut end: &File) {
    end.write_all(&1_u64.to_ne_bytes()).expect("signalled");
}

/// `surface`'s next commit made to wait for `fence`.
fn awaits(world: &World, surface: &WlSurface, fence: OwnedFd) {
    compositor::await_ready(&world.on_server::<ServerSurface>(surface), fence);
}

/// `buffer` attached to `surface` and committed, and the world pumped.
fn commit_and_pump(world: &mut World, surface: &WlSurface, buffer: &WlBuffer) {
    surface.attach(Some(buffer), 0, 0);
    surface.commit();
    world.pump();
}

/// The protocol id of the buffer `surface`'s current state shows.
fn buffer_shown(world: &World, surface: &WlSurface) -> Option<u32> {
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

/// How many frame callbacks `surface`'s current state holds for the
/// compositor to answer.
fn callbacks(world: &World, surface: &WlSurface) -> usize {
    compositor::with_state(&world.on_server::<ServerSurface>(surface), |state| {
        state.frame_callbacks.len()
    })
    .unwrap_or_default()
}

/// `surface`'s waiting updates released now, as a fence watched turning
/// readable releases them, and the world pumped.
fn release(world: &mut World, surface: &WlSurface) -> usize {
    let surface = world.on_server::<ServerSurface>(surface);
    let waiting = compositor::release(&surface, Duration::MAX, &mut world.server);
    world.pump();
    waiting.updates
}

/// Verifies: M22.70 (the readiness wait). Technique: state-transition.
/// Oracle: specification (the ready text `commitqueue` items 1-3).
///
/// An update waits for its fence with its frame callback, the surface
/// showing what it showed and its later updates behind it; another surface
/// applies at once; a hidden surface waits as a shown one; the fence
/// signalled, both apply in order and the callback is answered.
#[test]
fn an_update_not_ready_keeps_what_its_surface_showed_and_holds_no_other_surface() {
    let mut world = World::new();
    world.server.seen = Seen::Hidden;
    let late = world.surface();
    let other = world.surface();
    let first = world.buffer(4, 4);
    commit_and_pump(&mut world, &late, &first);
    let (waited, end) = fence();
    awaits(&world, &late, waited);
    let second = world.buffer(4, 4);
    late.attach(Some(&second), 0, 0);
    let callback = late.frame(&world.queue(), ());
    late.commit();
    world.pump();
    let third = world.buffer(4, 4);
    commit_and_pump(&mut world, &late, &third);
    assert_eq!(compositor::waiting(&world.on_server(&late)).updates, 2);
    assert_eq!(buffer_shown(&world, &late), Some(first.id().protocol_id()));
    assert_eq!(callbacks(&world, &late), 0, "the callback waits with it");
    // Another surface is never held.
    let its = world.buffer(4, 4);
    commit_and_pump(&mut world, &other, &its);
    assert_eq!(buffer_shown(&world, &other), Some(its.id().protocol_id()));
    // A release before the fence signalled applies nothing.
    assert_eq!(release(&mut world, &late), 2);
    let _ = world.heard();
    signal(&end);
    assert_eq!(release(&mut world, &late), 0);
    assert_eq!(buffer_shown(&world, &late), Some(third.id().protocol_id()));
    // The commit applied: its callback is the compositor's to answer as a
    // frame shows it, and its buffer, replaced unseen, the client's again.
    assert_eq!(callbacks(&world, &late), 1);
    let heard = world.heard();
    assert!(
        heard
            .iter()
            .any(|event| matches!(event, Event::Release(id) if *id == second.id())),
        "{heard:?}"
    );
    assert!(callback.is_alive(), "answered by a frame, not here");
    world.assert_served();
}

/// Verifies: M22.70 (the readiness wait). Technique: state-transition.
/// Oracle: specification (`wl_surface.commit`'s dependencies).
///
/// A synchronised subsurface's commit that waits for its fence holds the
/// parent's update that claimed it; the subsurface destroyed, it holds the
/// parent no longer.
#[test]
fn a_synchronised_subsurface_s_waiting_commit_holds_its_parent_until_it_leaves() {
    let mut world = World::new();
    let parent = world.surface();
    let child = world.surface();
    let subsurface = world.subsurface(&child, &parent);
    let (waited, _end) = fence();
    awaits(&world, &child, waited);
    let drawn = world.buffer(4, 4);
    child.attach(Some(&drawn), 0, 0);
    child.commit();
    let shown_by_parent = world.buffer(4, 4);
    commit_and_pump(&mut world, &parent, &shown_by_parent);
    assert_eq!(compositor::waiting(&world.on_server(&parent)).updates, 1);
    assert_eq!(buffer_shown(&world, &parent), None);
    // The subsurface gone, its claimed commit holds nothing: the parent's
    // update applies at the next release, never to wait for that fence.
    subsurface.destroy();
    world.pump();
    assert_eq!(release(&mut world, &parent), 0);
    assert_eq!(
        buffer_shown(&world, &parent),
        Some(shown_by_parent.id().protocol_id())
    );
    world.assert_served();
}

/// Verifies: M22.70 (the readiness wait). Technique: state-transition.
/// Oracle: specification (every way out ends the wait).
///
/// A surface destroyed while its update waits gives the update up: its
/// buffer released, nothing applied, and no fence held.
#[test]
fn a_surface_destroyed_while_its_update_waits_gives_it_up() {
    let mut world = World::new();
    let surface = world.surface();
    let (waited, _end) = fence();
    awaits(&world, &surface, waited);
    let buffer = world.buffer(4, 4);
    commit_and_pump(&mut world, &surface, &buffer);
    assert_eq!(compositor::waiting(&world.on_server(&surface)).updates, 1);
    let _ = world.heard();
    surface.destroy();
    let heard = world.heard();
    assert!(
        heard
            .iter()
            .any(|event| matches!(event, Event::Release(id) if *id == buffer.id())),
        "{heard:?}"
    );
    world.assert_served();
}

/// `world`'s surface committed with a fresh buffer, waiting for a fence
/// whose signaller goes without signalling, and released: what the
/// compositor was told of it since.
fn hung_up(world: &mut World, surface: &WlSurface) -> Vec<Unready> {
    let (reader, writer) = std::io::pipe().expect("a pipe");
    awaits(world, surface, OwnedFd::from(reader));
    let buffer = world.buffer(4, 4);
    commit_and_pump(world, surface, &buffer);
    assert_eq!(compositor::waiting(&world.on_server(surface)).updates, 1);
    drop(writer);
    assert_eq!(
        release(world, surface),
        0,
        "a fence that failed holds nothing"
    );
    assert_eq!(
        buffer_shown(world, surface),
        Some(buffer.id().protocol_id())
    );
    world
        .server
        .unready
        .drain(..)
        .map(|(_, unready)| unready)
        .collect()
}

/// Verifies: M22.70 (the readiness wait). Technique: state-transition.
/// Oracle: specification (a fence that ends badly applies the commit, and
/// is said once of each client that carries its access).
///
/// A fence whose signaller hung up unsignalled applies its update as one
/// signalled, and the compositor is told why: once of a client that
/// carries its access, every time of one that carries none.
#[test]
fn a_fence_whose_signaller_left_applies_its_update_with_why_once_per_client() {
    let mut world = World::<Harness>::served_as(Access::Public);
    let surface = world.surface();
    assert_eq!(
        hung_up(&mut world, &surface),
        [Unready::Failed(Errno::PIPE)]
    );
    assert_eq!(hung_up(&mut world, &surface), Vec::<Unready>::new());
    world.assert_served();
    let mut world = World::new();
    let surface = world.surface();
    for _ in 0..2 {
        assert_eq!(
            hung_up(&mut world, &surface),
            [Unready::Failed(Errno::PIPE)]
        );
    }
    world.assert_served();
}

/// One step of [`updates_apply_in_order_as_their_fences_signal`]: a
/// commit of surface `0` or `1`, waiting for a fence or not, or the
/// `n`-th fence made so far signalled.
#[derive(Debug, Clone, Copy)]
enum Act {
    Commit { surface: usize, fenced: bool },
    Signal(usize),
}

/// Up to a dozen steps.
fn steps() -> impl proptest::strategy::Strategy<Value = Vec<Act>> {
    prop::collection::vec(
        Union::new([
            (0_usize..2, prop::bool::ANY)
                .prop_map(|(surface, fenced)| Act::Commit { surface, fenced })
                .boxed(),
            (0_usize..6).prop_map(Act::Signal).boxed(),
        ]),
        1..12,
    )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: M22.70 (the readiness wait). Technique: property,
    /// state-transition. Oracle: a model -- each surface's queue as a list
    /// of commits, each with its fence or none, the front applied while its
    /// fence signalled: whatever the interleaving, each surface shows the
    /// last commit of the longest run of its queue whose fences signalled,
    /// in order, and the other surface's fences never hold it.
    #[test]
    fn updates_apply_in_order_as_their_fences_signal(steps in steps()) {
        let mut world = World::new();
        let surfaces = [world.surface(), world.surface()];
        // The model: each surface's waiting commits, as (buffer, fence),
        // and what it shows; each fence's end and whether it signalled.
        let mut queues: [Vec<(u32, Option<usize>)>; 2] = [Vec::new(), Vec::new()];
        let mut showing: [Option<u32>; 2] = [None, None];
        let mut ends: Vec<(File, bool)> = Vec::new();
        let mut buffers = Vec::new();
        for step in steps {
            match step {
                Act::Commit { surface, fenced } => {
                    let fenced = fenced.then(|| {
                        let (waited, end) = fence();
                        awaits(&world, &surfaces[surface], waited);
                        ends.push((end, false));
                        ends.len() - 1
                    });
                    let buffer = world.buffer(4, 4);
                    queues[surface].push((buffer.id().protocol_id(), fenced));
                    commit_and_pump(&mut world, &surfaces[surface], &buffer);
                    buffers.push(buffer);
                }
                Act::Signal(index) => {
                    if let Some((end, signalled)) = ends.get_mut(index) {
                        signal(end);
                        *signalled = true;
                    }
                }
            }
            for (index, surface) in surfaces.iter().enumerate() {
                let _ = release(&mut world, surface);
                while let Some(&(buffer, fenced)) = queues[index].first() {
                    if fenced.is_some_and(|fence| !ends[fence].1) {
                        break;
                    }
                    showing[index] = Some(buffer);
                    queues[index].remove(0);
                }
                prop_assert_eq!(buffer_shown(&world, surface), showing[index]);
                prop_assert_eq!(
                    compositor::waiting(&world.on_server(surface)).updates,
                    queues[index].len()
                );
            }
        }
    }
}
