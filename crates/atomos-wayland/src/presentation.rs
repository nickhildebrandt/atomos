// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! presentation-time: when a surface's content was shown, at version 2
//! (`wp_presentation`, stable).
//!
//! A client asks, with a surface's next commit, to be told when what that
//! commit shows reaches the screen (`wp_presentation.feedback`). The
//! feedback travels with the commit -- through a synchronised
//! subsurface's cache, into the surface's current state
//! ([`crate::compositor::SurfaceState::presentation_feedback`]) -- and the
//! compositor answers it once the frame showing it was presented
//! ([`presented`]), or once its content was replaced before any frame
//! showed it ([`discarded`]): Weston's rule, which `superseded` applies as
//! commits are merged, discards the feedback of a commit any later one
//! replaces, with feedback of its own or without. A surface destroyed discards whatever feedback it
//! still holds. Every feedback object ends with one of the two events.
//!
//! Version 2 changes one thing: the refresh a variable-rate output reports
//! may be a rate the compositor picks rather than nought ([`Refresh`]).
//!
//! The clock is `CLOCK_MONOTONIC`, the frame clock's (desktop-quality FL-1).
//!
//! Against Smithay's module: the feedback is a field of the surface's
//! typed state rather than a cached user-data entry, and it is bounded per
//! surface ([`quota::PRESENTATION_FEEDBACK`]).

use std::time::Duration;

use atomos_wayland_protocols::presentation_time::server::wp_presentation::{self, WpPresentation};
use atomos_wayland_protocols::presentation_time::server::wp_presentation_feedback::{
    Kind, WpPresentationFeedback,
};
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::GlobalId;
use atomos_wayland_server::{
    Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, Make, New, Resource, Taken,
};

use crate::compositor::with_inner;
use crate::output::Output;
use crate::quota::{self, Bound, Ending, refuse};

/// The version of `wp_presentation` served: 2, whose variable refresh may
/// be reported as a rate.
pub const PRESENTATION_VERSION: u32 = 2;

/// `CLOCK_MONOTONIC`'s identifier as `clock_gettime(2)` takes it on Linux:
/// the presentation clock every client is told of.
pub const CLOCK_MONOTONIC: u32 = 1;

/// The `wp_presentation` global.
#[derive(Debug)]
pub struct PresentationState {
    global: GlobalId,
}

impl PresentationState {
    /// The global, made on `display`.
    #[must_use]
    pub fn new<D>(display: &DisplayHandle) -> Self
    where
        D: GlobalDispatch<WpPresentation, ()> + 'static,
    {
        Self {
            global: display.create_global::<D, WpPresentation, ()>(PRESENTATION_VERSION, ()),
        }
    }

    /// The global.
    #[must_use]
    pub fn global(&self) -> GlobalId {
        self.global.clone()
    }
}

/// How the output that showed a frame refreshes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refresh {
    /// Unknown: nought is reported.
    Unknown,
    /// At a constant interval, in nanoseconds.
    Fixed(u32),
    /// At a variable rate, whose fastest interval is this, in nanoseconds:
    /// reported to a client of version 2 or later, and as nought to one of
    /// version 1, as the protocol says of each.
    Variable(u32),
}

/// A frame shown: when, how the output refreshes, and how it was shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Presented {
    /// When the frame turned into light, on `CLOCK_MONOTONIC`.
    pub time: Duration,
    /// How the output refreshes.
    pub refresh: Refresh,
    /// The output's vertical retrace counter at the frame; nought where it
    /// has none.
    pub sequence: u64,
    /// How the frame was shown: synchronised to the retrace, timed by the
    /// hardware, and so on.
    pub flags: Kind,
}

/// Each of `feedbacks` told that its content was shown as `presented`, on
/// `output` -- the client's own `wl_output` objects of it named first, as
/// `sync_output` -- and so ended.
pub fn presented(
    feedbacks: Vec<WpPresentationFeedback>,
    output: Option<&Output>,
    presented: &Presented,
) {
    let seconds = presented.time.as_secs();
    for feedback in feedbacks {
        if let (Some(output), Some(client)) = (output, feedback.client()) {
            for instance in output.instances_of(&client.id()) {
                feedback.sync_output(&instance);
            }
        }
        let refresh = match presented.refresh {
            Refresh::Fixed(interval) => interval,
            Refresh::Variable(interval) if feedback.version() >= 2 => interval,
            Refresh::Unknown | Refresh::Variable(_) => 0,
        };
        feedback.presented(
            high(seconds),
            low(seconds),
            presented.time.subsec_nanos(),
            refresh,
            high(presented.sequence),
            low(presented.sequence),
            presented.flags,
        );
    }
}

/// Each of `feedbacks` told that its content was never shown, and so ended.
pub fn discarded(feedbacks: Vec<WpPresentationFeedback>) {
    for feedback in feedbacks {
        feedback.discarded();
    }
}

/// The high 32 bits of `value`.
const fn high(value: u64) -> u32 {
    (value >> 32) as u32
}

/// The low 32 bits of `value`.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the low half is what is asked for"
)]
const fn low(value: u64) -> u32 {
    value as u32
}

/// The feedback of a later commit applied over `held`, the feedback an
/// earlier commit left: the later commit replaces the earlier content
/// before any frame showed it, whether it asked for feedback or not, so
/// the earlier feedback is discarded and the later one held (Weston's
/// `weston_surface_commit_state` and `weston_subsurface_commit_to_cache`).
pub(crate) fn superseded(
    held: &mut Vec<WpPresentationFeedback>,
    later: Vec<WpPresentationFeedback>,
) {
    discarded(std::mem::replace(held, later));
}

/// Every feedback a destroyed surface still holds -- asked for, waiting in
/// its cache, or current -- discarded: none of it will be shown.
pub(crate) fn surface_destroyed(surface: &WlSurface) {
    let held = with_inner(surface, |inner| {
        let mut held = std::mem::take(&mut inner.pending.presentation_feedback);
        if let Some(cached) = inner.cached.as_mut() {
            held.append(&mut cached.state.presentation_feedback);
        }
        held.append(&mut inner.current.presentation_feedback);
        held
    })
    .unwrap_or_default();
    discarded(held);
}

impl<D> GlobalDispatch<WpPresentation, (), D> for PresentationState
where
    D: GlobalDispatch<WpPresentation, ()>
        + Dispatch<WpPresentation, ()>
        + Make<WpPresentation, ()>
        + 'static,
{
    fn bind(
        _state: &mut D,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<WpPresentation>,
        _global_data: &(),
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        let (presentation, taken) = data_init.init(resource, ());
        presentation.clock_id(CLOCK_MONOTONIC);
        taken
    }
}

impl<D> Dispatch<WpPresentation, (), D> for PresentationState
where
    D: Dispatch<WpPresentation, ()> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _presentation: &WpPresentation,
        request: wp_presentation::Request,
        _data: &(),
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            // The objects it made live on.
            wp_presentation::Request::Destroy => {}
        }
    }
}

impl<D> Make<WpPresentation, (), D> for PresentationState
where
    D: Make<WpPresentation, ()> + Dispatch<WpPresentationFeedback, ()> + 'static,
{
    fn make(
        _state: &mut D,
        _client: &Client,
        _presentation: &WpPresentation,
        making: wp_presentation::Making,
        _data: &(),
        _handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        let wp_presentation::Making::Feedback { surface, callback } = making;
        feedback(&surface, callback, data_init)
    }
}

/// The feedback objects a surface may hold not yet applied.
const FEEDBACK: Bound = Bound::new(
    quota::PRESENTATION_FEEDBACK,
    "presentation feedbacks of one surface not yet applied",
);

/// `wp_presentation.feedback`: a feedback object added to `surface`'s
/// next commit, within [`quota::PRESENTATION_FEEDBACK`] together with what
/// its cache holds; refused, the client ended as out of memory, past it.
fn feedback<D>(
    surface: &WlSurface,
    callback: New<WpPresentationFeedback>,
    data_init: &mut DataInit<'_, D>,
) -> Taken
where
    D: Dispatch<WpPresentationFeedback, ()> + 'static,
{
    let held = with_inner(surface, |inner| {
        inner.pending.presentation_feedback.len()
            + inner
                .cached
                .as_ref()
                .map_or(0, |cached| cached.state.presentation_feedback.len())
    });
    if held.is_some_and(|held| !FEEDBACK.admits(held)) {
        return refuse(data_init, callback, FEEDBACK, Ending::NoMemory);
    }
    let (feedback, taken) = data_init.init(callback, ());
    with_inner(surface, |inner| {
        inner.pending.presentation_feedback.push(feedback);
    });
    taken
}

/// Delegates presentation-time's interfaces to [`PresentationState`] for
/// the compositor's state type `$state`.
#[macro_export]
macro_rules! delegate_presentation {
    ($state:ty) => {
        atomos_wayland_server::delegate_global_dispatch!($state: [atomos_wayland_protocols::presentation_time::server::wp_presentation::WpPresentation: ()] => $crate::presentation::PresentationState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::presentation_time::server::wp_presentation::WpPresentation: ()] => $crate::presentation::PresentationState);
        atomos_wayland_server::delegate_make!($state: [atomos_wayland_protocols::presentation_time::server::wp_presentation::WpPresentation: ()] => $crate::presentation::PresentationState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::presentation_time::server::wp_presentation_feedback::WpPresentationFeedback: ()] => $crate::compositor::Inert);
    };
}

#[cfg(test)]
mod tests {
    use super::{high, low};

    #[test]
    fn a_number_is_split_into_its_two_halves() {
        let value = 0x0123_4567_89ab_cdef_u64;
        assert_eq!(high(value), 0x0123_4567);
        assert_eq!(low(value), 0x89ab_cdef);
        assert_eq!(
            (u64::from(high(value)) << 32) | u64::from(low(value)),
            value
        );
    }
}
