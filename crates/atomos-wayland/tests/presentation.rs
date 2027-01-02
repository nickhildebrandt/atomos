// SPDX-License-Identifier: Apache-2.0

//! presentation-time over the wire: the clock a client is told, feedback
//! answered as presented on the client's own outputs or discarded, the
//! refresh each version is told, Weston's rule as commits replace one
//! another -- a synchronised subsurface's cached commits among them --, a
//! destroyed surface's feedback discarded, and the bound per surface.

mod common;

use std::time::Duration;

use atomos_wayland::compositor;
use atomos_wayland::presentation::{self, CLOCK_MONOTONIC, Presented, Refresh};
use atomos_wayland::presentation::{PRESENTATION_VERSION, PresentationState};
use atomos_wayland::quota;
use atomos_wayland_protocols::presentation_time::client::wp_presentation::WpPresentation;
use atomos_wayland_protocols::presentation_time::client::wp_presentation_feedback::{
    self, Kind, WpPresentationFeedback,
};
use atomos_wayland_protocols::presentation_time::server::wp_presentation_feedback as server_feedback;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface as ServerSurface;
use atomos_wayland_server::Resource as _;
use wayland_client::Proxy;
use wayland_client::WEnum;
use wayland_client::backend::ObjectId;
use wayland_client::protocol::wl_output::WlOutput;
use wayland_client::protocol::wl_surface::WlSurface;

use common::World;
use common::client::Event;
use common::server::Server;

/// A frame shown at 2^32 + 5 seconds and 7 nanoseconds, on a counter past
/// 32 bits: each number's two halves are told apart.
const SHOWN: Presented = Presented {
    time: Duration::new((1 << 32) + 5, 7),
    refresh: Refresh::Fixed(16_666_667),
    sequence: (3 << 32) + 9,
    flags: server_feedback::Kind::from_bits_retain(
        server_feedback::Kind::VSYNC.bits() | server_feedback::Kind::HW_COMPLETION.bits(),
    ),
};

/// What a feedback object was told, in order.
fn feedback_told(events: &[Event], feedback: &WpPresentationFeedback) -> Vec<String> {
    events
        .iter()
        .filter_map(|event| match event {
            Event::Feedback(id, event) if *id == feedback.id() => Some(match event {
                wp_presentation_feedback::Event::SyncOutput { output } => {
                    format!("sync_output {}", output.id().protocol_id())
                }
                wp_presentation_feedback::Event::Presented {
                    tv_sec_hi,
                    tv_sec_lo,
                    tv_nsec,
                    refresh,
                    seq_hi,
                    seq_lo,
                    flags,
                } => format!(
                    "presented {tv_sec_hi} {tv_sec_lo} {tv_nsec} {refresh} {seq_hi} {seq_lo} {flags:?}"
                ),
                wp_presentation_feedback::Event::Discarded => "discarded".to_owned(),
            }),
            _ => None,
        })
        .collect()
}

/// The feedback a surface's current state holds, taken as a compositor
/// takes it for the frame it draws.
fn current_feedback(
    world: &World,
    surface: &WlSurface,
) -> Vec<server_feedback::WpPresentationFeedback> {
    let surface: ServerSurface = world.on_server(surface);
    compositor::with_state(&surface, |state| {
        std::mem::take(&mut state.presentation_feedback)
    })
    .expect("a surface of the crate's")
}

/// A world with presentation-time bound at `version`.
fn bound(version: u32) -> (World, WpPresentation) {
    let mut world = World::new();
    let presentation = world.bind::<WpPresentation>(version);
    (world, presentation)
}

#[test]
fn a_client_is_told_the_monotonic_clock_when_it_binds() {
    let (mut world, _presentation) = bound(2);
    let heard = world.heard();
    assert!(
        heard
            .iter()
            .any(|event| matches!(event, Event::ClockId(clock) if *clock == CLOCK_MONOTONIC)),
        "{heard:?}"
    );
}

#[test]
fn a_presented_frame_names_each_of_the_clients_outputs_then_its_time() {
    let (mut world, presentation) = bound(2);
    let first: WlOutput = world.bind(4);
    let second: WlOutput = world.bind(4);
    let surface = world.surface();
    let feedback = presentation.feedback(&surface, &world.queue(), ());
    surface.commit();
    world.pump();
    let held = current_feedback(&world, &surface);
    assert_eq!(held.len(), 1);
    let output = world.server.output.clone();
    presentation::presented(held, Some(&output), &SHOWN);
    let heard = world.heard();
    assert_eq!(
        feedback_told(&heard, &feedback),
        [
            format!("sync_output {}", first.id().protocol_id()),
            format!("sync_output {}", second.id().protocol_id()),
            format!(
                "presented 1 5 7 16666667 3 9 {:?}",
                WEnum::Value(Kind::VSYNC | Kind::HW_COMPLETION)
            ),
        ]
    );
    // The event ends the object: the client's proxy is dead.
    assert!(!feedback.is_alive());
    world.assert_served();
}

#[test]
fn a_frame_presented_on_no_output_or_one_never_bound_names_none() {
    let (mut world, presentation) = bound(2);
    let surface = world.surface();
    let unnamed = presentation.feedback(&surface, &world.queue(), ());
    surface.commit();
    world.pump();
    presentation::presented(current_feedback(&world, &surface), None, &SHOWN);
    let other = presentation.feedback(&surface, &world.queue(), ());
    surface.commit();
    world.pump();
    // The client bound no wl_output: there is none of its own to name.
    let output = world.server.output.clone();
    presentation::presented(current_feedback(&world, &surface), Some(&output), &SHOWN);
    let heard = world.heard();
    for feedback in [&unnamed, &other] {
        let said = feedback_told(&heard, feedback);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].starts_with("presented "), "{said:?}");
    }
}

#[test]
fn a_variable_refresh_is_a_rate_to_version_two_and_nought_to_version_one() {
    for (version, expected) in [(1, 0), (2, 6_944_444)] {
        let (mut world, presentation) = bound(version);
        let surface = world.surface();
        let feedback = presentation.feedback(&surface, &world.queue(), ());
        surface.commit();
        world.pump();
        let shown = Presented {
            refresh: Refresh::Variable(6_944_444),
            ..SHOWN
        };
        presentation::presented(current_feedback(&world, &surface), None, &shown);
        let said = feedback_told(&world.heard(), &feedback);
        assert_eq!(
            said[0].split(' ').nth(4),
            Some(expected.to_string().as_str()),
            "version {version}: {said:?}"
        );
    }
    // An unknown refresh is nought to every version.
    let (mut world, presentation) = bound(2);
    let surface = world.surface();
    let feedback = presentation.feedback(&surface, &world.queue(), ());
    surface.commit();
    world.pump();
    let shown = Presented {
        refresh: Refresh::Unknown,
        ..SHOWN
    };
    presentation::presented(current_feedback(&world, &surface), None, &shown);
    let said = feedback_told(&world.heard(), &feedback);
    assert_eq!(said[0].split(' ').nth(4), Some("0"), "{said:?}");
}

#[test]
fn content_replaced_before_it_was_shown_is_discarded_by_any_later_commit() {
    let (mut world, presentation) = bound(2);
    let surface = world.surface();
    let replaced = presentation.feedback(&surface, &world.queue(), ());
    surface.commit();
    // A commit with feedback of its own replaces the content unseen.
    let unseen = presentation.feedback(&surface, &world.queue(), ());
    surface.commit();
    world.pump();
    assert_eq!(feedback_told(&world.heard(), &replaced), ["discarded"]);
    // A commit without feedback replaces it as well: the content the
    // feedback was for is never shown (Weston, `weston_surface_commit_state`).
    surface.commit();
    world.pump();
    assert_eq!(feedback_told(&world.heard(), &unseen), ["discarded"]);
    assert_eq!(current_feedback(&world, &surface).len(), 0);
}

#[test]
fn a_synchronised_subsurfaces_cached_commits_discard_what_they_replace() {
    let (mut world, presentation) = bound(2);
    let parent = world.surface();
    let child = world.surface();
    let _subsurface = world.subsurface(&child, &parent);
    let first = presentation.feedback(&child, &world.queue(), ());
    child.commit();
    let second = presentation.feedback(&child, &world.queue(), ());
    child.commit();
    world.pump();
    let heard = world.heard();
    // Both waited in the cache; the second replaced the first.
    assert_eq!(feedback_told(&heard, &first), ["discarded"]);
    assert_eq!(current_feedback(&world, &child).len(), 0);
    parent.commit();
    world.pump();
    let held = current_feedback(&world, &child);
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].id().protocol_id(), second.id().protocol_id());
}

#[test]
fn a_synchronised_subsurface_s_cached_commit_without_feedback_discards_the_earlier() {
    let (mut world, presentation) = bound(2);
    let parent = world.surface();
    let child = world.surface();
    let _subsurface = world.subsurface(&child, &parent);
    let cached = presentation.feedback(&child, &world.queue(), ());
    child.commit();
    // A second cached commit, with no feedback, replaces the content the
    // first was for (Weston, `weston_subsurface_commit_to_cache`).
    child.commit();
    world.pump();
    assert_eq!(feedback_told(&world.heard(), &cached), ["discarded"]);
    parent.commit();
    world.pump();
    assert_eq!(current_feedback(&world, &child).len(), 0);
}

#[test]
fn a_destroyed_surface_discards_every_feedback_it_holds() {
    let (mut world, presentation) = bound(2);
    let parent = world.surface();
    let child = world.surface();
    let subsurface = world.subsurface(&child, &parent);
    let cached = presentation.feedback(&child, &world.queue(), ());
    child.commit();
    world.pump();
    subsurface.destroy();
    // The cached commit still waits for the child's next commit, and a
    // new feedback is pending beside it.
    let pending = presentation.feedback(&child, &world.queue(), ());
    world.pump();
    let lone = world.surface();
    let current_one = presentation.feedback(&lone, &world.queue(), ());
    lone.commit();
    world.pump();
    child.destroy();
    lone.destroy();
    let heard = world.heard();
    for feedback in [&cached, &pending, &current_one] {
        assert_eq!(
            feedback_told(&heard, feedback),
            ["discarded"],
            "{feedback:?}"
        );
    }
    world.assert_served();
}

#[test]
fn feedback_is_bounded_per_surface_and_a_client_past_it_ended_alone() {
    let (mut world, presentation) = bound(2);
    let mut neighbour = world.neighbour();
    let parent = world.surface();
    let child = world.surface();
    let _subsurface = world.subsurface(&child, &parent);
    // Half waiting in the cache, half pending: they count together.
    for _ in 0..quota::PRESENTATION_FEEDBACK / 2 {
        let _ = presentation.feedback(&child, &world.queue(), ());
    }
    child.commit();
    world.pump();
    for _ in 0..quota::PRESENTATION_FEEDBACK / 2 {
        let _ = presentation.feedback(&child, &world.queue(), ());
    }
    world.assert_served();
    let _ = presentation.feedback(&child, &world.queue(), ());
    // wl_display.no_memory.
    let message = world.assert_refused("wl_display", 2);
    assert_eq!(
        message,
        format!(
            "at most {} presentation feedbacks of one surface not yet applied",
            quota::PRESENTATION_FEEDBACK
        )
    );
    world.assert_neighbour_served(&mut neighbour);
}

#[test]
fn feedback_outlives_the_object_that_made_it() {
    let (mut world, presentation) = bound(2);
    let surface = world.surface();
    let feedback = presentation.feedback(&surface, &world.queue(), ());
    presentation.destroy();
    surface.commit();
    world.pump();
    presentation::presented(current_feedback(&world, &surface), None, &SHOWN);
    let said = feedback_told(&world.heard(), &feedback);
    assert_eq!(said.len(), 1);
    assert_ne!(feedback.id(), ObjectId::null());
}

#[test]
fn the_global_is_served_at_its_version() {
    let display = atomos_wayland_server::Display::<Server>::new(atomos_wayland::quota::IDS)
        .expect("a display");
    let state = PresentationState::new::<Server>(&display.handle());
    let info = display
        .handle()
        .backend_handle()
        .global_info(&state.global())
        .expect("the global");
    assert_eq!(
        (info.interface.name, info.version),
        ("wp_presentation", PRESENTATION_VERSION)
    );
}
